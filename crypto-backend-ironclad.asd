(defsystem "crypto-backend-ironclad"
  :version "0.6.0"
  :description "Ironclad backend for crypto-protocol and secrets-protocol: signatures, certificates, key files and PKCS#12 in pure Lisp"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "crypto-protocol" "0.11.0") (:version "secrets-protocol" "0.2.0") "ironclad")

  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "backend")
               (:file "sign")
               (:file "math")
               (:file "secrets")
               (:file "end"))
  :in-order-to ((test-op (test-op "crypto-backend-ironclad/tests"))))

(defsystem "crypto-backend-ironclad/tests"
  :depends-on ("crypto-backend-ironclad" (:version "crypto-protocol" "0.7.0") "ironclad" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") (:version "ip-protocol" "0.1.1"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "vectors/rfc8032-ed25519")
               (:file "vectors/wycheproof-ed25519")
               (:file "vectors/wycheproof-ecdsa-p256")
               (:file "backend-test")
               (:file "sign-test")
               (:file "defaults-test")
               (:file "secrets-test")
               (:file "gold-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
