(defsystem "crypto-backend-ironclad"
  :version "0.3.0"
  :description "Ironclad backend for crypto-protocol and secrets-protocol (incl. signatures)"
  :author "egao1980"
  :license "MIT"
  :depends-on ((:version "crypto-protocol" "0.4.0") "secrets-protocol" "ironclad" "babel")

  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "backend")
               (:file "secrets"))
  :in-order-to ((test-op (test-op "crypto-backend-ironclad/tests"))))

(defsystem "crypto-backend-ironclad/tests"
  :depends-on ("crypto-backend-ironclad" "ironclad" "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "vectors/rfc8032-ed25519")
               (:file "vectors/wycheproof-ed25519")
               (:file "vectors/wycheproof-ecdsa-p256")
               (:file "backend-test")
               (:file "sign-test")
               (:file "defaults-test")
               (:file "secrets-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
