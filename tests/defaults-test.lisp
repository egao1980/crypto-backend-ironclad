(in-package #:crypto-backend-ironclad/tests)

;;; Key defaults (2026-12, crypto-protocol 0.4.0) and post-quantum calls,
;;; which this backend does not have: they signal crypto-unsupported.

(deftest new-key-defaults
  (ok (= 3072 (%rsa-bits (crypto-protocol:generate-key-pair :rsa-pss-sha256)))
      "RSA → 3072 bits")
  (ok (= 3072 (%rsa-bits (crypto-protocol:generate-key-pair :rsa))) ":rsa works too")
  (ok (typep (crypto-protocol:generate-key-pair :ec) 'ironclad:secp384r1-private-key)
      ":ec → P-384")
  (ok (typep (crypto-protocol:generate-key-pair :ec :curve :p-256)
             'ironclad:secp256r1-private-key))
  (ok (typep (crypto-protocol:generate-key-pair :ec :curve :p-521)
             'ironclad:secp521r1-private-key))
  (ok (signals (crypto-protocol:generate-key-pair :ec :curve :secp256k1)
               'crypto-protocol:crypto-unsupported)))

(deftest weak-rsa-key-restart
  (ok (signals (crypto-protocol:generate-key-pair :rsa :bits 1024)
               'crypto-protocol:crypto-weak-key))
  (let ((sk (handler-bind ((crypto-protocol:crypto-weak-key #'continue))
              (crypto-protocol:generate-key-pair :rsa :bits 1024))))
    (ok (= 1024 (%rsa-bits sk)) "CONTINUE: the caller insists")))

(deftest ecdsa-p384-p521-sign
  (dolist (algorithm '(:ecdsa-p384-sha384 :ecdsa-p521-sha512))
    (testing (string algorithm)
      (multiple-value-bind (sk pk) (crypto-protocol:generate-key-pair algorithm)
        (let* ((msg (ironclad:ascii-string-to-byte-array "cl-stack sign"))
               (sig (crypto-protocol:sign msg :algorithm algorithm :key sk)))
          (ok (= (if (eq algorithm :ecdsa-p384-sha384) 96 132) (length sig))
              "r || s")
          (ok (crypto-protocol:verify msg sig :algorithm algorithm :key pk))
          (ok (signals (crypto-protocol:verify (%flip msg) sig :algorithm algorithm :key pk)
                       'crypto-protocol:crypto-authentication-error))
          (ok (signals (crypto-protocol:sign msg :algorithm algorithm
                                                 :key (crypto-protocol:generate-key-pair
                                                       :ed25519))
                       'crypto-protocol:crypto-key-error)))))))

(deftest post-quantum-is-unsupported
  (let ((ed (crypto-protocol:generate-key-pair :ed25519))
        (pq-key (make-instance 'crypto-protocol:public-key
                               :der (make-array 4 :element-type '(unsigned-byte 8)
                                                  :initial-element 0)
                               :algorithm :ml-kem-768)))
    (dolist (algorithm '(:ml-dsa-65 :slh-dsa-sha2-128s))
      (testing (string algorithm)
        (ok (signals (crypto-protocol:generate-key-pair algorithm)
                     'crypto-protocol:crypto-unsupported))
        (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm algorithm :key ed)
                     'crypto-protocol:crypto-unsupported))
        (ok (signals (crypto-protocol:verify #(1 2 3) #(4) :algorithm algorithm :key ed)
                     'crypto-protocol:crypto-unsupported))))
    (ok (signals (crypto-protocol:generate-kem-key-pair :ml-kem-768)
                 'crypto-protocol:crypto-unsupported))
    (ok (signals (crypto-protocol:kem-encapsulate pq-key)
                 'crypto-protocol:crypto-unsupported))
    (let ((message (handler-case (crypto-protocol:generate-key-pair :ml-dsa-65)
                     (crypto-protocol:crypto-unsupported (c)
                       (princ-to-string c)))))
      (ok (search "crypto-backend-openssl" message) "points at the backend that has it"))))
