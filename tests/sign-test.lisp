(in-package #:crypto-backend-ironclad/tests)

(defun %flip (octets)
  (let ((out (copy-seq octets)))
    (setf (aref out 0) (logxor (aref out 0) 1))
    out))

(deftest sign-roundtrip
  (dolist (algorithm '(:ed25519 :rsa-pss-sha256 :ecdsa-p256-sha256 :rsa-pkcs1-sha256))
    (testing (string algorithm)
      (multiple-value-bind (sk pk)
          (crypto-protocol:generate-key-pair algorithm)
        (let* ((msg (ironclad:ascii-string-to-byte-array "cl-stack sign"))
               (sig (crypto-protocol:sign msg :algorithm algorithm :key sk)))
          (ok (crypto-protocol:verify msg sig :algorithm algorithm :key pk))
          (ok (signals (crypto-protocol:verify (%flip msg) sig
                                               :algorithm algorithm :key pk)
                       'crypto-protocol:crypto-authentication-error))
          (ok (signals (crypto-protocol:verify msg (%flip sig)
                                               :algorithm algorithm :key pk)
                       'crypto-protocol:crypto-authentication-error)))))))

(deftest ed25519-rfc8032-empty
  (let ((sig (crypto-protocol:sign #() :algorithm :ed25519
                                   :key *rfc8032-ed25519-seed*)))
    (ok (equalp *rfc8032-ed25519-sig* sig))
    (ok (crypto-protocol:verify #() sig :algorithm :ed25519
                                :key *rfc8032-ed25519-public*))))

(deftest ed25519-raw-octet-keys
  (multiple-value-bind (sk pk)
      (crypto-protocol:generate-key-pair :ed25519)
    (let* ((seed (getf (crypto-protocol:key-components sk) :seed))
           (pub (getf (crypto-protocol:key-components pk) :public))
           (msg #(1 2 3 4))
           (sig (crypto-protocol:sign msg :algorithm :ed25519 :key seed)))
      (ok (crypto-protocol:verify msg sig :algorithm :ed25519 :key pub)))))

(deftest jwt-aliases
  (multiple-value-bind (sk pk)
      (crypto-protocol:generate-key-pair :ed25519)
    (let* ((msg #(9 8 7))
           (sig (crypto-protocol:sign msg :algorithm :eddsa :key sk)))
      (ok (crypto-protocol:verify msg sig :algorithm :eddsa :key pk)))))

(deftest-parametrize wycheproof-ed25519
    ((id msg-hex sig-hex valid-p) :rows *wycheproof-ed25519-cases*)
  (let ((msg (if (zerop (length msg-hex))
                 #()
                 (ironclad:hex-string-to-byte-array msg-hex)))
        (sig (ironclad:hex-string-to-byte-array sig-hex)))
    (if valid-p
        (ok (crypto-protocol:verify msg sig :algorithm :ed25519
                                    :key *wycheproof-ed25519-pk*)
            id)
        (ok (signals (crypto-protocol:verify msg sig :algorithm :ed25519
                                             :key *wycheproof-ed25519-pk*)
                     'crypto-protocol:crypto-authentication-error)
            id))))

(deftest-parametrize wycheproof-ecdsa-p256
    ((id msg-hex sig-hex valid-p) :rows *wycheproof-p256-cases*)
  (let ((msg (ironclad:hex-string-to-byte-array msg-hex))
        (sig (ironclad:hex-string-to-byte-array sig-hex))
        (pk (wycheproof-p256-public)))
    (if valid-p
        (ok (crypto-protocol:verify msg sig :algorithm :ecdsa-p256-sha256 :key pk)
            id)
        (ok (signals (crypto-protocol:verify msg sig
                                             :algorithm :ecdsa-p256-sha256
                                             :key pk)
                     'crypto-protocol:crypto-authentication-error)
            id))))

;;; #20: backend options and foreign key objects signal crypto conditions.

(defun %rsa-bits (key)
  (crypto-protocol:key-size key))

(deftest generate-key-pair-options
  (let ((sk (crypto-protocol:generate-key-pair :rsa-pss-sha256 :bits 3072)))
    (ok (= 3072 (%rsa-bits sk)) ":bits sets the RSA size"))
  (ok (signals (crypto-protocol:generate-key-pair :rsa-pss-sha256 :bits 1024)
               'crypto-protocol:crypto-key-error)
      "RSA under 2048 bits")
  (ok (signals (crypto-protocol:generate-key-pair :rsa-pss-sha256 :bits "big")
               'crypto-protocol:crypto-key-error))
  (ok (signals (crypto-protocol:generate-key-pair :ed25519 :bits 256)
               'crypto-protocol:crypto-unsupported)
      ":bits only for RSA")
  (ok (signals (crypto-protocol:generate-key-pair :ecdsa-p256-sha256 :curve :p-384)
               'crypto-protocol:crypto-unsupported)
      "an option this backend does not know"))

(deftest crypto-protocol-key-objects
  "Since 0.4.0 keys are crypto-protocol objects; a broken one is a format error."
  (let ((sk (make-instance (quote crypto-protocol:private-key)
                           :der (make-array 48 :element-type (quote (unsigned-byte 8))
                                               :initial-element 0)
                           :algorithm :ed25519)))
    (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm :ed25519 :key sk)
                 (quote crypto-protocol:crypto-format-error))))
  (multiple-value-bind (sk pk) (crypto-protocol:generate-key-pair :ed25519)
    (ok (typep sk (quote crypto-protocol:private-key)))
    (ok (typep pk (quote crypto-protocol:public-key)))
    (ok (crypto-protocol:verify #(1) (crypto-protocol:sign #(1) :key sk) :key pk)
        "algorithm from the key")))

(deftest wrong-key-type-is-key-error
  (let ((ed (crypto-protocol:generate-key-pair :ed25519)))
    (dolist (algorithm '(:rsa-pss-sha256 :rsa-pkcs1-sha256 :ecdsa-p256-sha256))
      (testing (string algorithm)
        (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm algorithm :key ed)
                     'crypto-protocol:crypto-key-error))))
    (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm :ed25519 :key :nope)
                 'crypto-protocol:crypto-key-error))
    (ok (signals (crypto-protocol:verify #(1 2 3) (make-array 64 :initial-element 0)
                                         :algorithm :ed25519 :key 42)
                 'crypto-protocol:crypto-key-error))))

(deftest verify-wrong-key-type-is-key-error
  (multiple-value-bind (sk pk) (crypto-protocol:generate-key-pair :ed25519)
    (declare (ignore sk))
    (dolist (algorithm '(:rsa-pss-sha256 :rsa-pkcs1-sha256 :ecdsa-p256-sha256))
      (testing (string algorithm)
        (ok (signals (crypto-protocol:verify #(1 2 3) (make-array 64 :initial-element 0)
                                             :algorithm algorithm :key pk)
                     'crypto-protocol:crypto-key-error))))))

(deftest key-error-hides-key-octets
  "A key that does not fit is named by its type, never printed."
  (let* ((secret (make-array 32 :element-type '(unsigned-byte 8) :initial-element #xe1))
         (c (handler-case
                (progn (crypto-protocol:sign #(1 2 3) :key secret :algorithm :es256) nil)
              (crypto-protocol:crypto-key-error (e) e))))
    (ok (typep c 'crypto-protocol:crypto-key-error))
    (when c
      (let ((text (princ-to-string c)))
        (ok (null (search "225" text)) text)
        (ok (search "32" text) "says the length")))))

(deftest ecdsa-curve-hash-pairs
  "Certificates pair curves and hashes freely (crypto-protocol 0.5.1)."
  (let ((sk (crypto-protocol:generate-key-pair :ec :curve :p-384))
        (msg #(1 2 3)))
    (dolist (alg '(:ecdsa-p384-sha256 :ecdsa-p384-sha512 :ecdsa-p384-sha1))
      (testing (string alg)
        (let ((sig (crypto-protocol:sign msg :algorithm alg :key sk)))
          (ok (= 96 (length sig)))
          (ok (crypto-protocol:verify msg sig :algorithm alg :key sk))
          (ok (signals (crypto-protocol:verify msg sig :algorithm :ecdsa-p384-sha384 :key sk)
                       'crypto-protocol:crypto-authentication-error)))))))
