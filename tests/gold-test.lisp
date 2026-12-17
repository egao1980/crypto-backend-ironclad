(in-package #:crypto-backend-ironclad/tests)

;;; Certificates, key files and PKCS#12 with Ironclad math, against the Java
;;; (JDK + Bouncy Castle, main reference) and PyCA (second) gold files.

(defun fixture (name)
  (asdf:system-relative-pathname "crypto-backend-ironclad"
                                 (concatenate 'string "tests/fixtures/" name)))

(defun read-octets (path)
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let ((out (make-array (file-length in) :element-type '(unsigned-byte 8))))
      (read-sequence out in)
      out)))

(defun hex (octets) (ironclad:byte-array-to-hex-string octets))
(defun hexint (string) (parse-integer string :radix 16))

(defun read-gold (file)
  (with-open-file (in (fixture file) :external-format :utf-8)
    (with-standard-io-syntax
      (let ((*read-eval* nil)
            (*package* (find-package :crypto-backend-ironclad/tests)))
        (read in)))))

(defun %pq-p (algorithm)
  (and algorithm (crypto-protocol:pq-signature-algorithm-p algorithm)))

;;; PyCA

(deftest pyca-certificates
  (let* ((gold (read-gold "pyca/gold.sexp"))
         (certs (loop for g in (getf gold :certificates)
                      collect (cons g (crypto-protocol:load-certificate
                                       (fixture (concatenate 'string "pyca/" (getf g :file))))))))
    (loop for (g . c) in certs
          do (testing (getf g :file)
               (ok (equal (getf g :sha256) (hex (crypto-protocol:certificate-fingerprint c))))
               (ok (equal (getf g :sha1) (hex (crypto-protocol:certificate-fingerprint
                                               c :algorithm :sha1))))
               (ok (equal (getf g :subject-string) (crypto-protocol:certificate-subject-string c)))
               (let ((issuer (cdr (find (getf g :issuer-string) certs
                                        :key (lambda (x) (getf (car x) :subject-string))
                                        :test #'equal))))
                 (ok (crypto-protocol:verify-certificate-signature c issuer) "signature"))))))

(deftest pyca-keys
  (dolist (g (getf (read-gold "pyca/gold.sexp") :keys))
    (testing (getf g :file)
      (let ((key (crypto-protocol:load-private-key
                  (fixture (concatenate 'string "pyca/" (getf g :file)))
                  :password (getf g :password))))
        (ok (equal (getf g :pkcs8-der) (hex (crypto-protocol:key-der key))))
        (ok (equal (getf g :spki-der)
                   (hex (crypto-protocol:key-der (crypto-protocol:private-key-public-key key)))))))))

(deftest pyca-pkcs12
  (multiple-value-bind (k c extra)
      (crypto-protocol:load-pkcs12 (fixture "pyca/leaf.p12") :password "secret")
    (ok (eq :ec (crypto-protocol:key-algorithm k)))
    (ok (equal "CN=leaf.example.org" (crypto-protocol:certificate-subject-string c)))
    (ok (= 1 (length extra))))
  (ok (signals (crypto-protocol:load-pkcs12 (fixture "pyca/leaf.p12"))
               'crypto-protocol:crypto-password-required))
  (ok (signals (crypto-protocol:load-pkcs12 (fixture "pyca/leaf.p12") :password "nope")
               'crypto-protocol:crypto-bad-password)))

;;; Java

(defun %ip= (a b)
  (= (ip-protocol:ip-integer (ip-protocol:parse-ip a)) (ip-protocol:ip-integer (ip-protocol:parse-ip b))))

(defun %san= (java lisp)
  (and (= (length java) (length lisp))
       (every (lambda (j l)
                (and (eq (first j) (first l))
                     (if (eq (first j) :ip) (%ip= (second j) (second l)) (equal (second j) (second l)))))
              java lisp)))

(defun check-key-against (g key)
  (ok (eq (getf g :algorithm) (crypto-protocol:key-algorithm key)) "key algorithm")
  (unless (%pq-p (getf g :algorithm))
    (let ((c (crypto-protocol:key-components key)))
      (case (getf g :algorithm)
        (:rsa (ok (= (hexint (getf g :n)) (getf c :n)) "n")
              (ok (= (getf g :e) (getf c :e)) "e")
              (ok (= (hexint (getf g :d)) (getf c :d)) "d"))
        (:ec (ok (= (hexint (getf g :d)) (getf c :d)) "d")
             (ok (equal (getf g :point)
                        (hex (getf (crypto-protocol:key-components
                                    (crypto-protocol:private-key-public-key key))
                                   :point)))
                 "public point (derived when the file has none)"))
        ((:ed25519 :ed448) (ok (equal (getf g :seed) (hex (getf c :seed))) "seed"))))))

(defun check-certificate-against (g c pool)
  (ok (equal (getf g :subject-string) (crypto-protocol:certificate-subject-string c)))
  (ok (equal (getf g :issuer-string) (crypto-protocol:certificate-issuer-string c)))
  (ok (= (getf g :serial-number) (crypto-protocol:certificate-serial-number c)))
  (ok (= (getf g :not-after) (crypto-protocol:certificate-not-after c)))
  (ok (%san= (getf g :subject-alt-names) (crypto-protocol:certificate-subject-alt-names c)))
  (ok (equal (getf g :key-usage) (crypto-protocol:certificate-key-usage c)))
  (ok (equal (getf g :extended-key-usage) (crypto-protocol:certificate-extended-key-usage c)))
  (ok (equal (getf g :spki-der) (hex (crypto-protocol:key-der (crypto-protocol:certificate-public-key c)))))
  (ok (equal (getf g :sha256) (hex (crypto-protocol:certificate-fingerprint c))) "SHA-256 fingerprint")
  (let ((issuer (find (crypto-protocol:certificate-issuer-string c) pool
                      :key #'crypto-protocol:certificate-subject-string :test #'equal)))
    (cond ((%pq-p (crypto-protocol:certificate-signature-algorithm c))
           (ok (signals (crypto-protocol:verify-certificate-signature c issuer)
                        'crypto-protocol:crypto-unsupported)
               "PQ signatures: crypto-backend-openssl"))
          ((getf g :signature-valid)
           (ok (crypto-protocol:verify-certificate-signature c issuer) "signature, as the JDK"))
          (t (ok (signals (crypto-protocol:verify-certificate-signature c issuer)
                          'crypto-protocol:crypto-error)
                 "bad signature, as the JDK")))))

(defun check-against-java (dir gold-file)
  (let* ((gold (read-gold gold-file))
         (path (lambda (g) (fixture (format nil "~a/~a" dir (getf g :file)))))
         (pool (loop for g in gold when (eq (getf g :kind) :certificate)
                     collect (crypto-protocol:load-certificate (funcall path g)))))
    (dolist (g gold)
      (testing (getf g :file)
        (ok (null (getf g :error)) "the JDK read it")
        (ecase (getf g :kind)
          (:certificate (check-certificate-against
                         g (crypto-protocol:load-certificate (funcall path g)) pool))
          ((:private-key :encrypted-private-key)
           (check-key-against g (crypto-protocol:load-private-key (funcall path g)
                                                                  :password (getf g :password))))
          (:csr (let ((csr (crypto-protocol:load-csr (funcall path g))))
                  (ok (equal (getf g :subject-string) (crypto-protocol:csr-subject-string csr)))
                  (ok (%san= (getf g :subject-alt-names) (crypto-protocol:csr-subject-alt-names csr)))
                  (if (getf g :signature-valid)
                      (ok (crypto-protocol:verify-csr-signature csr))
                      (ok (signals (crypto-protocol:verify-csr-signature csr)
                                   'crypto-protocol:crypto-error)))))
          (:pkcs12
           (let ((entry (first (getf g :entries))))
             (if (%pq-p (getf entry :algorithm))
                 (ok (signals (crypto-protocol:load-pkcs12 (funcall path g) :password (getf g :password))
                              'crypto-protocol:crypto-error))
                 (multiple-value-bind (k c extra)
                     (crypto-protocol:load-pkcs12 (funcall path g) :password (getf g :password))
                   (check-key-against entry k)
                   (ok (equal (getf entry :chain)
                              (mapcar (lambda (x) (hex (crypto-protocol:certificate-fingerprint x)))
                                      (cons c extra)))
                       "certificate chain, in order"))))))))))

(deftest java-made-files
  (check-against-java "java" "java/java-gold.sexp"))

(defparameter +java-signatures+
  ;; signature file, algorithm, public key from, form
  '(("sig-ecdsa-p384-sha384.der" :ecdsa-p384-sha384 "ca-cert.der" :der)
    ("sig-ecdsa-p256-sha256.raw" :ecdsa-p256-sha256 "leaf-cert.der" :raw)
    ("sig-rsa-pkcs1-sha256.bin" :rsa-pkcs1-sha256 "rsa-cert.der" :raw)
    ("sig-rsa-pss-sha256.bin" :rsa-pss-sha256 "rsa-cert.der" :raw)
    ("sig-ed25519.bin" :ed25519 "ed25519-cert.der" :raw)
    ("sig-ml-dsa-65.bin" :ml-dsa-65 "ml-dsa-65-cert.der" :raw)))

(deftest java-signatures-verify
  (let ((msg (read-octets (fixture "java/msg.txt"))))
    (loop for (file algorithm cert form) in +java-signatures+
          do (let* ((pub (crypto-protocol:certificate-public-key
                          (crypto-protocol:load-certificate (fixture (concatenate 'string "java/" cert)))))
                    (sig (read-octets (fixture (concatenate 'string "java/" file))))
                    (sig (if (eq form :der)
                             (crypto-protocol:ecdsa-der-to-raw sig (ceiling (crypto-protocol:key-size pub) 8))
                             sig)))
               (testing file
                 (if (%pq-p algorithm)
                     (ok (signals (crypto-protocol:verify msg sig :algorithm algorithm :key pub)
                                  'crypto-protocol:crypto-unsupported))
                     (progn
                       (ok (crypto-protocol:verify msg sig :algorithm algorithm :key pub))
                       (ok (signals (crypto-protocol:verify (subseq msg 1) sig :algorithm algorithm :key pub)
                                    'crypto-protocol:crypto-authentication-error)))))))))

;;; Lisp-made with Ironclad math; tests/java/run.sh read / verify gave the JDK's view.

(defparameter +lisp-message+
  (map '(simple-array (unsigned-byte 8) (*)) #'char-code (format nil "hello from lisp~%")))

(defun write-lisp-made (&optional (dir (fixture "lisp-made/")))
  "Make tests/fixtures/lisp-made/ afresh (random keys), then run
tests/java/check.sh --update to record what the JDK sees."
  (ensure-directories-exist dir)
  (flet ((out (name octets)
           (with-open-file (s (merge-pathnames name dir) :direction :output
                              :element-type '(unsigned-byte 8) :if-exists :supersede)
             (write-sequence octets s))))
    (let* ((ca-key (crypto-protocol:generate-key-pair :ec))
           (leaf-key (crypto-protocol:generate-key-pair :ec :curve :p-256))
           (rsa-key (crypto-protocol:load-private-key (fixture "java/rsa-key.der")))
           (ed-key (crypto-protocol:generate-key-pair :ed25519))
           (nb (encode-universal-time 0 0 0 1 1 2026 0))
           (ca (crypto-protocol:make-self-signed-certificate
                ca-key :subject '(("C" . "NL") ("O" . "Lisp") ("CN" . "Lisp Ironclad CA"))
                       :ca t :path-length 0 :key-usage '(:key-cert-sign :crl-sign)
                       :not-before nb :days 3650))
           (leaf (crypto-protocol:make-certificate
                  :subject '(("CN" . "leaf.lisp.test")) :issuer ca
                  :public-key (crypto-protocol:private-key-public-key leaf-key)
                  :signing-key ca-key :not-before nb :days 365
                  :subject-alt-names '((:dns "leaf.lisp.test") (:ip "192.0.2.9") (:ip "2001:db8::9"))
                  :key-usage '(:digital-signature) :extended-key-usage '(:server-auth)))
           (rsa (crypto-protocol:make-certificate
                 :subject '(("CN" . "rsa.lisp.test")) :issuer ca
                 :public-key (crypto-protocol:private-key-public-key rsa-key)
                 :signing-key ca-key :not-before nb :days 365))
           (rsa-self (crypto-protocol:make-self-signed-certificate
                      rsa-key :subject '(("CN" . "rsa-self.lisp.test")) :not-before nb
                              :days 365 :hash :sha512))
           (ed (crypto-protocol:make-self-signed-certificate
                ed-key :subject '(("CN" . "ed25519.lisp.test")) :not-before nb :days 365))
           (csr (crypto-protocol:make-csr leaf-key :subject '(("CN" . "csr.lisp.test"))
                                                   :subject-alt-names '((:dns "csr.lisp.test")))))
      (out "ca-cert.der" (crypto-protocol:certificate-der ca))
      (out "leaf-cert.der" (crypto-protocol:certificate-der leaf))
      (out "rsa-cert.der" (crypto-protocol:certificate-der rsa))
      (out "rsa-self-cert.der" (crypto-protocol:certificate-der rsa-self))
      (out "ed25519-cert.der" (crypto-protocol:certificate-der ed))
      (out "csr.der" (crypto-protocol:csr-der csr))
      (out "leaf-key-enc.der" (crypto-protocol:encode-private-key leaf-key :encoding :der
                                                                           :password "secret"))
      (out "ed25519-key.der" (crypto-protocol:key-der ed-key))
      (out "leaf.p12" (crypto-protocol:encode-pkcs12 :private-key leaf-key :certificate leaf
                                                     :ca-certificates (list ca)
                                                     :password "secret" :name "leaf"))
      (out "msg.txt" +lisp-message+)
      (loop for (file algorithm key) in
            (list (list "sig-ecdsa-p384-sha384.raw" :ecdsa-p384-sha384 ca-key)
                  (list "sig-ecdsa-p256-sha256.raw" :ecdsa-p256-sha256 leaf-key)
                  (list "sig-rsa-pkcs1-sha256.bin" :rsa-pkcs1-sha256 rsa-key)
                  (list "sig-rsa-pss-sha256.bin" :rsa-pss-sha256 rsa-key)
                  (list "sig-ecdsa-p256-sha384.raw" :ecdsa-p256-sha384 leaf-key)
                  (list "sig-ed25519.bin" :ed25519 ed-key))
            do (out file (crypto-protocol:sign +lisp-message+ :algorithm algorithm :key key))))))

(deftest lisp-made-files-as-the-jdk-sees-them
  (check-against-java "lisp-made" "lisp-made/java-gold.sexp")
  (dolist (g (read-gold "lisp-made/java-gold.sexp"))
    (when (member (getf g :kind) '(:certificate :csr))
      (ok (eq t (getf g :signature-valid)) (format nil "the JDK verifies ~a" (getf g :file))))))

(deftest lisp-signatures-verify-in-java
  (let ((verdicts (read-gold "lisp-made/java-verify.sexp")))
    (ok (= 6 (length verdicts)))
    (dolist (v verdicts)
      (ok (eq t (getf v :valid)) (getf v :signature)))))

(deftest live-round-trip
  "Fresh keys each run: build, encode, load, verify, all in Lisp."
  (multiple-value-bind (sk pk) (crypto-protocol:generate-key-pair :ec :curve :p-256)
    (let* ((cert (crypto-protocol:make-self-signed-certificate sk :subject '(("CN" . "live"))))
           (p12 (crypto-protocol:encode-pkcs12 :private-key sk :certificate cert :password "pw"))
           (enc (crypto-protocol:encode-private-key sk :password "pw")))
      (ok (crypto-protocol:verify-certificate-signature cert cert))
      (ok (equalp (crypto-protocol:key-der pk)
                  (crypto-protocol:key-der (crypto-protocol:certificate-public-key cert))))
      (multiple-value-bind (k c) (crypto-protocol:load-pkcs12 p12 :password "pw")
        (ok (equalp (crypto-protocol:key-der sk) (crypto-protocol:key-der k)))
        (ok (equalp (crypto-protocol:certificate-der cert) (crypto-protocol:certificate-der c))))
      (ok (signals (crypto-protocol:load-pkcs12 p12 :password "nope")
                   'crypto-protocol:crypto-bad-password))
      (ok (equalp (crypto-protocol:key-der sk)
                  (crypto-protocol:key-der (crypto-protocol:load-private-key enc :password "pw"))))
      (ok (signals (crypto-protocol:load-private-key enc :password "nope")
                   'crypto-protocol:crypto-bad-password)))))

;;; Password hashes and AES-GCM: tests/java/run.sh kdf (BC Argon2 + PBKDF2,
;;; JCA AES/GCM) and tests/fixtures/pyca/gen-kdf-aead.py (PyCA).

(defun kdf-rows (file kind)
  (remove kind (read-gold file) :key (lambda (row) (getf row :kind)) :test-not #'eq))

(defun unhex (string) (ironclad:hex-string-to-byte-array string))

(defun check-password-rows (file)
  (let ((rows (kdf-rows file :password)))
    (ok (plusp (length rows)))
    (dolist (row rows)
      (destructuring-bind (&key algorithm password params salt digest &allow-other-keys) row
        (testing (format nil "~a ~a" algorithm params)
          (let ((stored (format nil "~a$~a$~a$~a" algorithm params salt digest)))
            (ok (secrets-protocol:verify-password password stored) "right password")
            (ng (secrets-protocol:verify-password (concatenate 'string password "!") stored)
                "wrong password")))))))

(defun check-gcm-rows (file)
  (let ((rows (kdf-rows file :aes-gcm)))
    (ok (plusp (length rows)))
    (dolist (row rows)
      (destructuring-bind (&key key nonce aad plaintext ciphertext tag tag-lengths
                           &allow-other-keys)
          row
        (let ((key (unhex key)) (nonce (unhex nonce)) (pt (unhex plaintext))
              (ct (unhex ciphertext)) (tag (unhex tag))
              (aad (if (string= aad "") nil (unhex aad))))
          (multiple-value-bind (our-ct our-nonce our-tag)
              (crypto-protocol:aead-encrypt pt :key key :nonce nonce :aad aad)
            (declare (ignore our-nonce))
            (ok (equalp ct our-ct) "same ciphertext")
            (ok (equalp tag our-tag) "same tag"))
          (loop for (n . accepted) in tag-lengths
                do (testing (format nil "~d-octet tag" n)
                     (ok (eq accepted
                             (handler-case
                                 (equalp pt (crypto-protocol:aead-decrypt
                                             ct :key key :nonce nonce :aad aad
                                             :tag (subseq tag 0 n)))
                               (crypto-protocol:crypto-authentication-error () nil)))
                         "same verdict as the reference"))))))))

(deftest password-hashes-match-java
  (check-password-rows "java/kdf-aead-gold.sexp"))

(deftest password-hashes-match-pyca
  (check-password-rows "pyca/kdf-aead-gold.sexp"))

(deftest aes-gcm-matches-java
  (check-gcm-rows "java/kdf-aead-gold.sexp"))

(deftest aes-gcm-matches-pyca
  (check-gcm-rows "pyca/kdf-aead-gold.sexp"))
