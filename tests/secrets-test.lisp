(in-package #:crypto-backend-ironclad/tests)

(deftest random-bytes-length
  (ok (= 16 (length (secrets-protocol:random-bytes 16))))
  (ok (not (equalp (secrets-protocol:random-bytes 8)
                   (secrets-protocol:random-bytes 8)))))

(deftest token-hex-and-urlsafe
  (let ((h (secrets-protocol:token-hex 8))
        (u (secrets-protocol:token-urlsafe 8)))
    (ok (= 16 (length h)))
    (ok (every (lambda (c) (digit-char-p c 16)) h))
    (ok (>= (length u) 10))
    (ok (not (find #\= u)))))

(deftest constant-time-equal
  (let ((a (ironclad:hex-string-to-byte-array "010203"))
        (b (ironclad:hex-string-to-byte-array "010203"))
        (c (ironclad:hex-string-to-byte-array "010204")))
    (ok (secrets-protocol:constant-time-equal a b))
    (ng (secrets-protocol:constant-time-equal a c))
    (ng (secrets-protocol:constant-time-equal a (ironclad:hex-string-to-byte-array "01")))))

(deftest uuid-v4
  (let ((u (secrets-protocol:uuid :version :v4)))
    (ok (= 36 (length u)))
    (ok (char= #\- (char u 8)))
    (ok (char= #\4 (char u 14)))
    (ok (find (char u 19) "89ab"))
    (ok (every (lambda (c) (or (char= c #\-) (digit-char-p c 16))) u))))

(deftest uuid-v4-bits-from-octets
  ;; All-ones and all-zeros input: only the version and variant bits change.
  (ok (string= "ffffffff-ffff-4fff-bfff-ffffffffffff"
               (crypto-backend-ironclad::make-uuid-v4
                (make-array 16 :element-type '(unsigned-byte 8) :initial-element #xff))))
  (ok (string= "00000000-0000-4000-8000-000000000000"
               (crypto-backend-ironclad::make-uuid-v4
                (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))))

(deftest uuid-v4-unique
  (let ((seen (make-hash-table :test 'equal)))
    (dotimes (i 1000) (setf (gethash (secrets-protocol:uuid :version :v4) seen) t))
    (ok (= 1000 (hash-table-count seen)))))

(deftest uuid-v4-ignores-random-state
  ;; A fresh process starts from the same *RANDOM-STATE*. Replay one state
  ;; twice: the UUIDs must still differ, and the state must not advance.
  (let* ((seed (make-random-state nil))
         (a (let ((*random-state* (make-random-state seed)))
              (list (secrets-protocol:uuid :version :v4) (random most-positive-fixnum))))
         (b (let ((*random-state* (make-random-state seed)))
              (list (secrets-protocol:uuid :version :v4) (random most-positive-fixnum))))
         (untouched (let ((*random-state* (make-random-state seed)))
                      (random most-positive-fixnum))))
    (ok (string/= (first a) (first b)))
    (ok (= untouched (second a) (second b)))))

(deftest uuid-v7
  (let ((u (secrets-protocol:uuid :version :v7)))
    (ok (= 36 (length u)))
    (ok (char= #\- (char u 8)))
    (ok (char= #\7 (char u 14)))
    (ok (find (char u 19) "89ab"))
    (ok (not (string= u (secrets-protocol:uuid :version :v7))))))

(defun hash-params (hash)
  "\"alg$params$salt$digest\" → (values alg params)."
  (let* ((a (position #\$ hash))
         (b (position #\$ hash :start (1+ a))))
    (values (subseq hash 0 a) (subseq hash (1+ a) b))))

(deftest password-argon2i-roundtrip
  (let* ((hash (secrets-protocol:hash-password "s3cret" :algorithm :argon2i)))
    (ok (secrets-protocol:verify-password "s3cret" hash))
    (ng (secrets-protocol:verify-password "wrong" hash))))

(deftest password-pbkdf2-roundtrip
  "PBKDF2-HMAC-SHA256 at the OWASP 600k. Its verify path at small counts is
in the Java / PyCA vectors (gold-test)."
  #+abcl
  (skip "PBKDF2 at 600k iterations takes about 9 minutes per call on ABCL")
  #-abcl
  (let ((hash (secrets-protocol:hash-password "s3cret" :algorithm :pbkdf2-sha256)))
    (multiple-value-bind (alg params) (hash-params hash)
      (ok (string= "pbkdf2-sha256" alg))
      (ok (string= "i=600000" params)))
    (ok (secrets-protocol:verify-password "s3cret" hash))
    (ng (secrets-protocol:verify-password "nope" hash))))

(deftest password-argon2id-roundtrip
  (let ((hash (secrets-protocol:hash-password "s3cret" :algorithm :argon2id)))
    (multiple-value-bind (alg params) (hash-params hash)
      (ok (string= "argon2id" alg))
      (ok (string= "m=19456,t=2" params) "OWASP: 19 MiB, 2 passes"))
    (ok (secrets-protocol:verify-password "s3cret" hash))
    (ng (secrets-protocol:verify-password "wrong" hash))))

(deftest password-default-cost
  "The protocol default (:argon2i) costs 19 MiB, 3 passes."
  (multiple-value-bind (alg params) (hash-params (secrets-protocol:hash-password "s3cret"))
    (ok (string= "argon2i" alg))
    (ok (string= "m=19456,t=3" params))))

(deftest password-old-default-verifies
  "Rows written by 0.4.0 (argon2i, m=16, t=2; PBKDF2 100k) still verify."
  (let ((old (concatenate 'string "argon2i$m=16,t=2$0102030405060708090a0b0c0d0e0f10$"
                          "48bc5a25df00e72a330d2159ff662487508c29644a298c3986cddd3d366e0a57")))
    (ok (secrets-protocol:verify-password "hunter2" old))
    (ng (secrets-protocol:verify-password "hunter3" old))))

(deftest-parametrize password-malformed-hash
    ((hash why)
     ("bcrypt$a$00$00" "unknown algorithm")
      ("pbkdf2-sha256$i=zz$00$00" "not a number")
      ("pbkdf2-sha256$i=1$00$" "empty digest")
      ("pbkdf2-sha256$i=1000$$00112233445566778899aabbccddeeff" "empty salt")
      ("pbkdf2-sha256$i=+5$0011223344556677$00112233445566778899aabbccddeeff" "sign")
      ("pbkdf2-sha256$i=0$0011223344556677$00112233445566778899aabbccddeeff" "zero")
      ("pbkdf2-sha256$i=99999999$0011223344556677$00112233445566778899aabbccddeeff" "i cap")
      ("argon2i$m=99999999,t=2$0011223344556677$00112233445566778899aabbccddeeff" "m cap")
      ("argon2id$m=19456,t=99999$0011223344556677$00112233445566778899aabbccddeeff" "t cap")
      ("argon2id$m=4,t=2$0011223344556677$00112233445566778899aabbccddeeff" "m below 8")
      ("argon2id$m=64$0011223344556677$00112233445566778899aabbccddeeff" "t missing")
      ("argon2id$m=64,t=1,x=2$0011223344556677$00112233445566778899aabbccddeeff" "extra key")
      ("argon2id$m=64,m=64,t=1$0011223344556677$00112233445566778899aabbccddeeff" "repeated key")
      ("argon2id$m=64,t=1$0011$00112233445566778899aabbccddeeff" "salt under 8 octets")
      ("argon2id$m=64,t=1$0011223344556677$zz" "digest not hex")
      ("argon2id$m=64,t=1$001122334455667$00112233445566778899aabbccddeeff" "odd hex")
      ("argon2id$m=64,t=1$0011223344556677$0011" "digest under 16 octets")
      ("argon2id$m=64,t=1$0011223344556677$00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00" "digest over 64 octets")
      ("" "empty")
      ("$$$" "empty fields"))
  (ok (signals (secrets-protocol:verify-password "x" hash) 'secrets-protocol:secrets-error)
      why))

(deftest password-hash-interns-nothing
  (let ((name "ZQ-UNKNOWN-ALG-7731"))
    (ok (signals (secrets-protocol:verify-password
                  "x" (format nil "~(~a~)$q-param-7731=1$0011$0011" name))
                 'secrets-protocol:secrets-error))
    (ok (null (find-symbol name :keyword)))
    (ok (null (find-symbol "Q-PARAM-7731" :keyword)))))

(deftest dual-backend-binding
  (ok (eq crypto-protocol:*crypto-backend* secrets-protocol:*secrets-backend*))
  (ok (typep crypto-protocol:*crypto-backend* 'crypto-backend-ironclad:ironclad-crypto-backend)))
