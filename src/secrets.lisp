(in-package #:crypto-backend-ironclad)

;;; secrets-protocol methods — same Ironclad backend (CSPRNG / UUID / KDFs).
;;; Not a separate "os" backend: entropy comes from Ironclad's OS PRNG.

(defmethod secrets-protocol:backend-random-bytes ((backend ironclad-crypto-backend) n)
  (declare (ignore backend))
  (ironclad:random-data n))

;;; RFC 9562 §5.4: 122 CSPRNG bits, version nibble 4, variant 10xx.
;;; Never CL RANDOM: a fresh image's *RANDOM-STATE* repeats across processes.
(defun make-uuid-v4 (octets)
  "UUID v4 string from 16 random OCTETS (version and variant bits set)."
  (check-type octets (vector (unsigned-byte 8) 16))
  (let ((octets (copy-seq octets)))
    (setf (aref octets 6) (logior (logand (aref octets 6) #x0f) #x40)
          (aref octets 8) (logior (logand (aref octets 8) #x3f) #x80))
    (secrets-protocol::%uuid-string octets)))

(defmethod secrets-protocol:backend-uuid ((backend ironclad-crypto-backend) &key (version :v4))
  (declare (ignore backend))
  (ecase version
    ((:v4 :4)
     (make-uuid-v4 (ironclad:random-data 16)))
    ((:v7 :7)
     (secrets-protocol:make-uuid-v7
      :random-bytes (ironclad:random-data 10)))))

(defun %hex (octets)
  (with-output-to-string (s)
    (loop for b across octets do (format s "~2,'0x" b))))

(defparameter *password-schemes*
  ;; (kind name ((parameter low high cost-for-new-hashes) ...))
  ;; Argon2id: OWASP minimum (19 MiB, 2 passes, 1 lane). Argon2i: same memory,
  ;; one more pass. PBKDF2-HMAC-SHA256: OWASP 600k. Caps: 256 MiB, 16 passes,
  ;; 2M iterations, so a hostile stored hash costs bounded memory and time.
  '((:argon2id "argon2id" ((:m 8 262144 19456) (:t 1 16 2)))
    (:argon2i "argon2i" ((:m 8 262144 19456) (:t 1 16 3)))
    (:pbkdf2-sha256 "pbkdf2-sha256" ((:i 1 2000000 600000))))
  "Password hash schemes: name in the hash string, parameters with bounds and cost.")

(defun %malformed (what)
  (error 'secrets-protocol:secrets-error
         :message (format nil "malformed password hash: ~a" what)))

(defun %unhex (hex low high what)
  "Octets of HEX, which must hold LOW to HIGH octets."
  (unless (and (evenp (length hex))
               (<= low (floor (length hex) 2) high)
               (every (lambda (c) (digit-char-p c 16)) hex))
    (%malformed what))
  (ironclad:hex-string-to-byte-array hex))

(defun %encode-hash (alg params salt digest)
  (format nil "~a$~a$~a$~a" alg params (%hex salt) (%hex digest)))

(defun %parse-hash (hash)
  "HASH \"alg$k=v,...$salt-hex$digest-hex\" → (values scheme parameters salt digest),
each field checked."
  (unless (stringp hash)
    (%malformed "not a string"))
  (let ((parts (uiop:split-string hash :separator '(#\$))))
    (unless (= (length parts) 4)
      (%malformed "wrong number of fields"))
    (destructuring-bind (alg params salt-hex digest-hex) parts
      (let ((scheme (or (find alg *password-schemes* :key #'second :test #'string-equal)
                        (%malformed "unknown algorithm"))))
        (values scheme
                (%parse-params params (third scheme))
                (%unhex salt-hex 8 64 "salt")
                (%unhex digest-hex 16 64 "digest"))))))

(defun %parse-params (params spec)
  "PARAMS \"k=v,...\" → the values in SPEC's order. Each key of SPEC once, no
others, each value a decimal within its bounds. Interns nothing."
  (let ((pairs (uiop:split-string params :separator '(#\,))))
    (unless (= (length pairs) (length spec))
      (%malformed "wrong parameters"))
    (loop for (key low high) in spec
          collect (let* ((prefix (format nil "~(~a~)=" key))
                         (pair (or (find-if (lambda (pair)
                                              (and (> (length pair) (length prefix))
                                                   (string= prefix pair :end2 (length prefix))))
                                            pairs)
                                   (%malformed (format nil "no ~(~a~)" key))))
                         (digits (subseq pair (length prefix))))
                    (unless (and (<= (length digits) 10)
                                 (every (lambda (c) (char<= #\0 c #\9)) digits))
                      (%malformed (format nil "~(~a~) is not a number" key)))
                    (let ((value (parse-integer digits)))
                      (unless (<= low value high)
                        (%malformed (format nil "~(~a~) out of range ~d..~d" key low high)))
                      value)))))

(defun %derive (kind parameters password salt length)
  (handler-case
      (ecase kind
        ((:argon2i :argon2id)
         (destructuring-bind (m passes) parameters
           (ironclad:derive-key (ironclad:make-kdf kind :block-count m)
                                password salt passes length)))
        ((:pbkdf2-sha256)
         (ironclad:derive-key (ironclad:make-kdf :pbkdf2 :digest :sha256)
                              password salt (first parameters) length)))
    (ironclad:ironclad-error ()
      (error 'secrets-protocol:secrets-error
             :message (format nil "~(~a~) parameters not supported" kind)))))

(defmethod secrets-protocol:backend-password-hash
    ((backend ironclad-crypto-backend) password &key (algorithm :argon2i))
  (declare (ignore backend))
  (let* ((password (coerce password '(simple-array (unsigned-byte 8) (*))))
         (kind (if (eq algorithm :pbkdf2) :pbkdf2-sha256 algorithm))
         (scheme (or (assoc kind *password-schemes*)
                     (error 'secrets-protocol:secrets-error
                            :message (format nil "unsupported password hash algorithm ~s"
                                             algorithm))))
         (costs (mapcar #'fourth (third scheme)))
         (salt (ironclad:random-data 16))
         (digest (%derive kind costs password salt 32)))
    (%encode-hash (second scheme)
                  (format nil "~{~(~a~)=~d~^,~}"
                          (loop for (key) in (third scheme)
                                for cost in costs
                                append (list key cost)))
                  salt digest)))

(defmethod secrets-protocol:backend-password-verify
    ((backend ironclad-crypto-backend) password hash)
  (declare (ignore backend))
  (multiple-value-bind (scheme parameters salt expected) (%parse-hash hash)
    (let ((password (coerce password '(simple-array (unsigned-byte 8) (*)))))
      (secrets-protocol:constant-time-equal
       (%derive (first scheme) parameters password salt (length expected))
       expected))))
