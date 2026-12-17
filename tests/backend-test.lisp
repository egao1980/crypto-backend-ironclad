(in-package #:crypto-backend-ironclad/tests)

(deftest digest-sha256-abc
  (let* ((data (ironclad:ascii-string-to-byte-array "abc"))
         (d (crypto-protocol:digest data :algorithm :sha256)))
    (ok (string-equal
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
         (ironclad:byte-array-to-hex-string d)))))

(deftest hmac-sha256
  (let* ((key (ironclad:ascii-string-to-byte-array "key"))
         (msg (ironclad:ascii-string-to-byte-array "msg"))
         (h (crypto-protocol:hmac key msg :algorithm :sha256)))
    (ok (string-equal
         "2d93cbc1be167bcb1637a4a23cbff01a7878f0c50ee833954ea5221bb1b8c628"
         (ironclad:byte-array-to-hex-string h)))))

(deftest incremental-digest
  (let ((ctx (crypto-protocol:make-hasher crypto-protocol:*crypto-backend* :sha256)))
    (crypto-protocol:update! ctx (ironclad:ascii-string-to-byte-array "ab"))
    (crypto-protocol:update! ctx (ironclad:ascii-string-to-byte-array "c"))
    (ok (equalp (crypto-protocol:finalize ctx)
                (crypto-protocol:digest (ironclad:ascii-string-to-byte-array "abc"))))))

(deftest seal-unseal-roundtrip
  (let* ((key (ironclad:random-data 32))
         (pt (ironclad:ascii-string-to-byte-array "hello sealed world"))
         (aad (ironclad:ascii-string-to-byte-array "meta"))
         (blob (crypto-protocol:seal pt :key key :aad aad)))
    (ok (equalp pt (crypto-protocol:unseal blob :key key :aad aad)))
    (ok (signals (crypto-protocol:unseal blob :key key)
                 'crypto-protocol:crypto-authentication-error))
    (let ((bad (copy-seq blob)))
      (setf (aref bad (1- (length bad))) (logxor (aref bad (1- (length bad))) 1))
      (ok (signals (crypto-protocol:unseal bad :key key :aad aad)
                   'crypto-protocol:crypto-authentication-error)))))

(deftest aead-wrong-key
  (let* ((key1 (ironclad:random-data 32))
         (key2 (ironclad:random-data 32))
         (pt (ironclad:ascii-string-to-byte-array "x"))
         (blob (crypto-protocol:seal pt :key key1)))
    (ok (signals (crypto-protocol:unseal blob :key key2)
                 'crypto-protocol:crypto-authentication-error))))

(deftest aead-gcm-rejects-short-tags
  "A GCM tag is 16 octets: shorter or longer ones fail, the empty one included
(Ironclad alone compares only as many octets as the tag has)."
  (let* ((key (ironclad:random-data 32))
         (pt (ironclad:ascii-string-to-byte-array "secret text")))
    (multiple-value-bind (ct nonce tag) (crypto-protocol:aead-encrypt pt :key key)
      (ok (= 16 (length tag)))
      (ok (equalp pt (crypto-protocol:aead-decrypt ct :key key :nonce nonce :tag tag)))
      (dolist (n '(0 1 4 8 12 15))
        (testing (format nil "~d-octet prefix of the real tag" n)
          (ok (signals (crypto-protocol:aead-decrypt ct :key key :nonce nonce
                                                        :tag (subseq tag 0 n))
                       'crypto-protocol:crypto-authentication-error))))
      (testing "17 octets"
        (ok (signals (crypto-protocol:aead-decrypt
                      ct :key key :nonce nonce
                      :tag (concatenate '(vector (unsigned-byte 8)) tag #(0)))
                     'crypto-protocol:crypto-authentication-error)))
      (testing "no 1-octet tag passes"
        (ok (zerop (loop for b below 256
                         count (handler-case
                                   (progn
                                     (crypto-protocol:aead-decrypt
                                      ct :key key :nonce nonce
                                      :tag (make-array 1 :element-type '(unsigned-byte 8)
                                                         :initial-element b))
                                     t)
                                 (crypto-protocol:crypto-authentication-error () nil)))))))))

(deftest generate-key-length
  (ok (= 32 (length (crypto-protocol:generate-key)))))

(deftest builtin-sha256-matches-ironclad
  "crypto-protocol 0.6.0 has a built-in SHA-256 / HMAC-SHA256 (backend NIL).
Ironclad, when loaded, takes over; both must give the same octets."
  (ok (typep crypto-protocol:*crypto-backend* 'crypto-backend-ironclad:ironclad-crypto-backend)
      "ironclad is the current backend")
  (let ((bad 0) (state (make-random-state t)))
    (flet ((octets (n)
             (let ((v (make-array n :element-type '(unsigned-byte 8))))
               (dotimes (i n v) (setf (aref v i) (random 256 state))))))
      (dolist (n (append (loop for n from 0 to 260 collect n) '(1000 4099 65536 100003)))
        (let* ((msg (octets n))
               (key (octets (mod (* n 7) 150)))
               (mine (crypto-protocol:make-hasher nil :sha256))
               (theirs (crypto-protocol:make-hasher crypto-protocol:*crypto-backend* :sha256))
               (cut (floor n 3)))
          (dolist (ctx (list mine theirs))
            (crypto-protocol:update! ctx msg :end cut)
            (crypto-protocol:update! ctx msg :start cut))
          (unless (and (equalp (crypto-protocol:digest msg)
                               (crypto-protocol:digest msg :backend nil))
                       (equalp (crypto-protocol:hmac key msg)
                               (crypto-protocol:hmac key msg :backend nil))
                       (equalp (crypto-protocol:finalize mine)
                               (crypto-protocol:finalize theirs)))
            (incf bad)))))
    (ok (zerop bad) (format nil "~d lengths where built-in and ironclad differ" bad))))

(deftest builtin-sha512-matches-ironclad
  "crypto-protocol 0.7.0 has a built-in SHA-512 / HMAC-SHA512 (backend NIL),
u64 words on SBCL, 32-bit halves on the other Lisps. Ironclad must give the
same octets on each."
  (let ((bad 0) (state (make-random-state t)))
    (flet ((octets (n)
             (let ((v (make-array n :element-type '(unsigned-byte 8))))
               (dotimes (i n v) (setf (aref v i) (random 256 state))))))
      (dolist (n (append (loop for n from 0 to 400 collect n) '(1000 4099 65536 100003)))
        (let* ((msg (octets n))
               (key (octets (mod (* n 7) 300)))
               (mine (crypto-protocol:make-hasher nil :sha512))
               (theirs (crypto-protocol:make-hasher crypto-protocol:*crypto-backend* :sha512))
               (cut (floor n 3)))
          (dolist (ctx (list mine theirs))
            (crypto-protocol:update! ctx msg :end cut)
            (crypto-protocol:update! ctx msg :start cut))
          (unless (and (equalp (crypto-protocol:digest msg :algorithm :sha512)
                               (crypto-protocol:digest msg :algorithm :sha512 :backend nil))
                       (equalp (crypto-protocol:hmac key msg :algorithm :sha512)
                               (crypto-protocol:hmac key msg :algorithm :sha512 :backend nil))
                       (equalp (crypto-protocol:finalize mine)
                               (crypto-protocol:finalize theirs)))
            (incf bad)))))
    (ok (zerop bad) (format nil "~d lengths where built-in and ironclad differ" bad))))
