(in-package #:crypto-backend-ironclad)

;;; Signatures: Ed25519 / Ed448, RSA-PSS and RSA PKCS#1 v1.5 (SHA-1/2),
;;; ECDSA P-256 / P-384 / P-521 (raw r || s). Keys: crypto-protocol key objects
;;; (GENERATE-KEY-PAIR, LOAD-PRIVATE-KEY, certificates), Ironclad key objects,
;;; or raw Ed25519 octets.
;;;
;;; Ironclad's RSA and ECDSA are not constant-time. Fine for loading and
;;; verifying certificates; servers that sign under load should use
;;; crypto-backend-openssl.

(defparameter +sign-algorithms+
  ;; name kind hash curve. ECDSA: every curve / SHA pair (certificates mix them).
  `((:ed25519 :eddsa nil :ed25519)
    (:ed448 :eddsa nil :ed448)
    (:rsa-pss-sha256 :rsa-pss :sha256) (:rsa-pss-sha384 :rsa-pss :sha384)
    (:rsa-pss-sha512 :rsa-pss :sha512)
    (:rsa-pkcs1-sha1 :rsa-pkcs1 :sha1) (:rsa-pkcs1-sha224 :rsa-pkcs1 :sha224)
    (:rsa-pkcs1-sha256 :rsa-pkcs1 :sha256) (:rsa-pkcs1-sha384 :rsa-pkcs1 :sha384)
    (:rsa-pkcs1-sha512 :rsa-pkcs1 :sha512)
    ,@(loop for (curve tag) in '((:p-256 "P256") (:p-384 "P384") (:p-521 "P521"))
            nconc (loop for hash in '(:sha1 :sha224 :sha256 :sha384 :sha512)
                        collect (list (intern (format nil "ECDSA-~a-~a" tag hash) :keyword)
                                      :ecdsa hash curve)))))

(defparameter +sign-aliases+
  '((:eddsa . :ed25519) (:ps256 . :rsa-pss-sha256) (:ps384 . :rsa-pss-sha384)
    (:ps512 . :rsa-pss-sha512) (:rs256 . :rsa-pkcs1-sha256) (:rs384 . :rsa-pkcs1-sha384)
    (:rs512 . :rsa-pkcs1-sha512) (:es256 . :ecdsa-p256-sha256) (:secp256r1 . :ecdsa-p256-sha256)
    (:es384 . :ecdsa-p384-sha384) (:secp384r1 . :ecdsa-p384-sha384)
    (:es512 . :ecdsa-p521-sha512) (:secp521r1 . :ecdsa-p521-sha512)))

(defparameter +ironclad-curves+
  '((:p-256 :secp256r1 32) (:p-384 :secp384r1 48) (:p-521 :secp521r1 66)))

(defun %unsupported-algorithm (algorithm)
  (error 'crypto-protocol:crypto-unsupported
         :message (if (or (crypto-protocol:pq-signature-algorithm-p algorithm)
                          (crypto-protocol:kem-algorithm-p algorithm))
                      (format nil "post-quantum ~s is not in the Ironclad backend; ~
use crypto-backend-openssl" algorithm)
                      (format nil "unsupported signature algorithm ~s" algorithm))))

(defun %sign-spec (algorithm)
  "→ (name kind hash curve) for ALGORITHM or an alias of it."
  (or (assoc (or (cdr (assoc algorithm +sign-aliases+)) algorithm) +sign-algorithms+)
      (%unsupported-algorithm algorithm)))

(defun %normalize-sign-algorithm (algorithm)
  (first (%sign-spec algorithm)))

(defun %key-summary (key)
  "What KEY is, for an error message: its type and size, never its contents."
  (typecase key
    (string (format nil "a ~d-character string" (length key)))
    (vector (format nil "a ~d-element vector" (length key)))
    (t (let ((type (type-of key)))
         (format nil "a ~(~a~)" (if (consp type) (first type) type))))))

(defun %key-error (key algorithm wanted)
  (error 'crypto-protocol:crypto-key-error
         :message (format nil "~a needs ~a, got ~a" algorithm wanted (%key-summary key))))

;;; crypto-protocol keys <-> Ironclad keys

(defun %curve-entry (curve)
  (or (assoc curve +ironclad-curves+)
      (error 'crypto-protocol:crypto-unsupported
             :message (format nil "curve ~s is not in the Ironclad backend" curve))))

(defun %protocol-kind (key)
  (case (crypto-protocol:key-algorithm key)
    ((:rsa :rsa-pss) :rsa)
    (:ec :ec)
    ((:ed25519 :ed448) (crypto-protocol:key-algorithm key))
    (t (%unsupported-algorithm (crypto-protocol:key-algorithm key)))))

(defun %ironclad-private (key)
  "Ironclad private key for KEY (a crypto-protocol PRIVATE-KEY or an Ironclad key)."
  (if (typep key 'crypto-protocol:private-key)
      (let ((c (crypto-protocol:key-components key)))
        (ecase (%protocol-kind key)
          (:rsa (ironclad:make-private-key :rsa :n (getf c :n) :d (getf c :d)
                                                :p (getf c :p) :q (getf c :q)))
          (:ec (destructuring-bind (name kind size) (%curve-entry (getf c :curve))
                 (declare (ignore name))
                 (ironclad:make-private-key
                  kind :x (ironclad:integer-to-octets (getf c :d) :n-bits (* 8 size))
                       :y (getf c :point))))
          ((:ed25519 :ed448)
           (ironclad:make-private-key (crypto-protocol:key-algorithm key)
                                      :x (getf c :seed) :y (getf c :public)))))
      key))

(defun %ironclad-public (key)
  "Ironclad public key for KEY (crypto-protocol PUBLIC-KEY or PRIVATE-KEY, or Ironclad)."
  (typecase key
    (crypto-protocol:private-key
     (%ironclad-public (crypto-protocol:private-key-public-key key)))
    (crypto-protocol:public-key
     (let ((c (crypto-protocol:key-components key)))
       (ecase (%protocol-kind key)
         (:rsa (ironclad:make-public-key :rsa :n (getf c :n) :e (getf c :e)))
         (:ec (ironclad:make-public-key (second (%curve-entry (getf c :curve)))
                                        :y (getf c :point)))
         ((:ed25519 :ed448)
          (ironclad:make-public-key (crypto-protocol:key-algorithm key) :y (getf c :public))))))
    (t key)))

(defun %protocol-private (ikey)
  "crypto-protocol PRIVATE-KEY for an Ironclad private key."
  (etypecase ikey
    (ironclad:secp256r1-private-key (%protocol-ec ikey :p-256))
    (ironclad:secp384r1-private-key (%protocol-ec ikey :p-384))
    (ironclad:secp521r1-private-key (%protocol-ec ikey :p-521))
    (ironclad:ed25519-private-key
     (crypto-protocol:make-private-key :ed25519 :seed (ironclad:ed25519-key-x ikey)
                                                :public (ironclad:ed25519-key-y ikey)))
    (ironclad:ed448-private-key
     (crypto-protocol:make-private-key :ed448 :seed (ironclad:ed448-key-x ikey)
                                              :public (ironclad:ed448-key-y ikey)))))

(defun %protocol-ec (ikey curve)
  (let ((parts (ironclad:destructure-private-key ikey)))
    (crypto-protocol:make-private-key :ec :curve curve
                                          :d (ironclad:octets-to-integer (getf parts :x))
                                          :point (getf parts :y))))

;;; Key generation

(defun %generate-rsa (bits)
  "RSA key with e = 65537 (Ironclad's own GENERATE-KEY-PAIR picks a random e)."
  (let ((e 65537)
        (half (floor bits 2)))
    (loop
      (let* ((p (ironclad:generate-prime (- bits half)))
             (q (ironclad:generate-prime half))
             (n (* p q)))
        (when (and (/= p q) (= bits (integer-length n))
                   (= 1 (gcd e (1- p))) (= 1 (gcd e (1- q))))
          (let* ((lambda* (lcm (1- p) (1- q)))
                 (d (mod (nth-value 1 (ironclad:egcd e lambda*)) lambda*)))
            (assert (= 1 (mod (* e d) lambda*)))
            (return (crypto-protocol:make-private-key :rsa :n n :e e :d d :p p :q q))))))))

(defparameter +ec-curves+
  '((:p-256 . :ecdsa-p256-sha256) (:p-384 . :ecdsa-p384-sha384)
    (:p-521 . :ecdsa-p521-sha512))
  "Curves for :ec key generation and the ECDSA algorithm each one signs with.")

(defun %keygen-algorithm (algorithm curve)
  "ALGORITHM as a signature algorithm: :rsa → RSA keys, :ec / :ecdsa → ECDSA on
CURVE (default crypto-protocol:*default-ec-curve*)."
  (case algorithm
    ((:rsa :rsa-pss) :rsa-pss-sha256)
    ((:ec :ecdsa)
     (let ((curve (or curve crypto-protocol:*default-ec-curve*)))
       (or (cdr (assoc curve +ec-curves+))
           (error 'crypto-protocol:crypto-unsupported
                  :message (format nil "curve ~s is not in the Ironclad backend (~{~s~^ ~})"
                                   curve (mapcar #'car +ec-curves+))))))
    (t (%normalize-sign-algorithm algorithm))))

(defmethod crypto-protocol:backend-generate-key-pair
    ((backend ironclad-crypto-backend) algorithm
     &rest options &key (bits nil bits-p) (curve nil curve-p) &allow-other-keys)
  "→ (values private-key public-key), crypto-protocol key objects (since 0.4.0).
Options: :BITS (RSA only, integer >= 1024, default 3072; crypto-protocol
signals CRYPTO-WEAK-KEY under 2048 first), :CURVE (:ec only: :p-256, :p-384
default, :p-521). Any other option is CRYPTO-UNSUPPORTED."
  (declare (ignore backend))
  (when (and curve-p (not (member algorithm '(:ec :ecdsa))))
    (error 'crypto-protocol:crypto-unsupported
           :message (format nil "generate-key-pair ~s: :curve is for :ec only" algorithm)))
  (let* ((algorithm (%keygen-algorithm algorithm curve))
         (kind (second (%sign-spec algorithm)))
         (other (loop for (k nil) on options by #'cddr
                      unless (member k '(:bits :curve)) collect k)))
    (when other
      (error 'crypto-protocol:crypto-unsupported
             :message (format nil "generate-key-pair ~s: option~p ~{~s~^, ~} not ~
supported by the Ironclad backend" algorithm (length other) other)))
    (when (and bits-p (not (member kind '(:rsa-pss :rsa-pkcs1))))
      (error 'crypto-protocol:crypto-unsupported
             :message (format nil "generate-key-pair ~s: :bits is for RSA only" algorithm)))
    (when (and bits-p (not (typep bits '(integer 1024))))
      (error 'crypto-protocol:crypto-key-error
             :message (format nil "RSA :bits must be an integer >= 1024, got ~s" bits)))
    (let ((private
            (ecase kind
              ((:rsa-pss :rsa-pkcs1) (%generate-rsa (or bits crypto-protocol:*default-rsa-bits*)))
              (:eddsa (%protocol-private (ironclad:generate-key-pair (fourth (%sign-spec algorithm)))))
              (:ecdsa (%protocol-private
                       (ironclad:generate-key-pair
                        (second (%curve-entry (fourth (%sign-spec algorithm))))))))))
      (values private (crypto-protocol:private-key-public-key private)))))

;;; Sign / verify

(defparameter +digest-info-prefixes+
  ;; RFC 8017 section 9.2, note 1
  '((:sha1 . #(#x30 #x21 #x30 #x09 #x06 #x05 #x2b #x0e #x03 #x02 #x1a #x05 #x00 #x04 #x14))
    (:sha224 . #(#x30 #x2d #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65 #x03 #x04 #x02 #x04
                 #x05 #x00 #x04 #x1c))
    (:sha256 . #(#x30 #x31 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65 #x03 #x04 #x02 #x01
                 #x05 #x00 #x04 #x20))
    (:sha384 . #(#x30 #x41 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65 #x03 #x04 #x02 #x02
                 #x05 #x00 #x04 #x30))
    (:sha512 . #(#x30 #x51 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65 #x03 #x04 #x02 #x03
                 #x05 #x00 #x04 #x40))))

(defun %modulus-octets (ikey)
  (ceiling (integer-length (getf (if (typep ikey 'ironclad:rsa-private-key)
                                     (ironclad:destructure-private-key ikey)
                                     (ironclad:destructure-public-key ikey))
                                 :n))
           8))

(defun %pkcs1-v15-encode (hash message k)
  "EMSA-PKCS1-v1_5 encoding of MESSAGE for a K-octet modulus."
  (let* ((t* (concatenate '(simple-array (unsigned-byte 8) (*))
                          (cdr (assoc hash +digest-info-prefixes+))
                          (ironclad:digest-sequence hash (%simple message))))
         (pad (- k 3 (length t*))))
    (when (< pad 8)
      (error 'crypto-protocol:crypto-key-error :message "RSA key too short for this hash"))
    (concatenate '(simple-array (unsigned-byte 8) (*))
                 #(0 1) (make-array pad :element-type '(unsigned-byte 8) :initial-element #xff)
                 #(0) t*)))

(defun %ecdsa-digest (hash message curve)
  "HASH of MESSAGE cut to the curve order's size (FIPS 186-5 6.4.1: leftmost bits;
P-256 and P-384 orders are whole octets, P-521 is longer than any SHA-2)."
  (let ((d (ironclad:digest-sequence hash message))
        (n (third (%curve-entry curve))))
    (if (> (length d) n) (subseq d 0 n) d)))

(defparameter +key-types+
  '((:rsa ironclad:rsa-private-key ironclad:rsa-public-key "an RSA key")
    (:p-256 ironclad:secp256r1-private-key ironclad:secp256r1-public-key "a P-256 key")
    (:p-384 ironclad:secp384r1-private-key ironclad:secp384r1-public-key "a P-384 key")
    (:p-521 ironclad:secp521r1-private-key ironclad:secp521r1-public-key "a P-521 key")
    (:ed25519 ironclad:ed25519-private-key ironclad:ed25519-public-key "an Ed25519 key")
    (:ed448 ironclad:ed448-private-key ironclad:ed448-public-key "an Ed448 key")))

(defun %ed25519-octets-key (key privatep)
  "Raw Ed25519 octets: 32-octet seed (or 64 seed || public) / 32-octet public."
  (let ((key (%simple key)))
    (if privatep
        (let ((seed (if (= (length key) 64) (subseq key 0 32) key)))
          (unless (= (length seed) 32)
            (error 'crypto-protocol:crypto-key-error
                   :message "ed25519 private key must be 32 (or 64) octets"))
          (ironclad:make-private-key :ed25519 :x seed))
        (progn
          (unless (= (length key) 32)
            (error 'crypto-protocol:crypto-key-error
                   :message "ed25519 public key must be 32 octets"))
          (ironclad:make-public-key :ed25519 :y key)))))

(defun %ironclad-key (key spec privatep)
  "KEY as the Ironclad key SPEC (from %SIGN-SPEC) needs, or CRYPTO-KEY-ERROR."
  (destructuring-bind (name kind &optional hash curve) spec
    (declare (ignore hash))
    (let* ((family (if (member kind '(:rsa-pss :rsa-pkcs1)) :rsa curve))
           (entry (assoc family +key-types+))
           (ikey (cond ((and (eq name :ed25519) (typep key '(vector (unsigned-byte 8))))
                        (%ed25519-octets-key key privatep))
                       ((and (typep key 'crypto-protocol:crypto-key)
                             (not (member (crypto-protocol:key-algorithm key)
                                          (if (eq family :rsa) '(:rsa :rsa-pss)
                                              (list (if (member family '(:ed25519 :ed448))
                                                        family :ec))))))
                        (%key-error key name (fourth entry)))
                       (privatep (%ironclad-private key))
                       (t (%ironclad-public key)))))
      (when (and (not privatep) (typep ikey (second entry)))
        (setf ikey (ecase family
                     (:rsa (%key-error key name "an RSA public key"))
                     ((:ed25519 :ed448)
                      (ironclad:make-public-key family :y (getf (ironclad:destructure-private-key ikey) :y)))
                     ((:p-256 :p-384 :p-521)
                      (ironclad:make-public-key (second (%curve-entry family))
                                                :y (getf (ironclad:destructure-private-key ikey) :y))))))
      (unless (typep ikey (if privatep (second entry) (third entry)))
        (%key-error key name (fourth entry)))
      ikey)))

(defmethod crypto-protocol:backend-sign
    ((backend ironclad-crypto-backend) algorithm key message &key)
  (declare (ignore backend))
  (let* ((spec (%sign-spec algorithm))
         (ikey (%ironclad-key key spec t))
         (message (%simple message)))
    (destructuring-bind (name kind &optional hash curve) spec
      (declare (ignore name))
      (ecase kind
        (:eddsa (ironclad:sign-message ikey message))
        (:rsa-pss (ironclad:sign-message ikey message :pss hash))
        (:rsa-pkcs1 (ironclad:sign-message
                     ikey (%pkcs1-v15-encode hash message (%modulus-octets ikey))))
        (:ecdsa (ironclad:sign-message ikey (%ecdsa-digest hash message curve)))))))

(defmethod crypto-protocol:backend-verify
    ((backend ironclad-crypto-backend) algorithm key message signature &key)
  (declare (ignore backend))
  (let* ((spec (%sign-spec algorithm))
         (ikey (%ironclad-key key spec nil))
         (message (%simple message))
         (signature (%simple signature)))
    (unless (handler-case
                (destructuring-bind (name kind &optional hash curve) spec
                  (declare (ignore name))
                  (ecase kind
                    (:eddsa (ironclad:verify-signature ikey message signature))
                    (:rsa-pss
                     (and (= (length signature) (%modulus-octets ikey))
                          (ironclad:verify-signature ikey message signature :pss hash)))
                    (:rsa-pkcs1
                     (let ((k (%modulus-octets ikey)))
                       (and (= (length signature) k)
                            (ironclad:verify-signature
                             ikey (%pkcs1-v15-encode hash message k) signature))))
                    (:ecdsa
                     (and (= (length signature) (* 2 (third (%curve-entry curve))))
                          (ironclad:verify-signature
                           ikey (%ecdsa-digest hash message curve) signature)))))
              (crypto-protocol:crypto-error (c) (error c))
              (error () nil))
      (error 'crypto-protocol:crypto-authentication-error
             :message "signature verification failed"))
    t))
