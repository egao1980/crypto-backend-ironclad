(in-package #:crypto-backend-ironclad)

;;; Math for crypto-protocol's certificates, key files and PKCS#12: random
;;; bytes, PBKDF2, AES / 3DES CBC, public keys from private ones.

(defmethod crypto-protocol:backend-random-bytes ((b ironclad-crypto-backend) n)
  (%simple (secrets-protocol:random-bytes n)))

(defmethod crypto-protocol:backend-pbkdf2 ((b ironclad-crypto-backend) hash password salt
                                           iterations length)
  (ironclad:derive-key (ironclad:make-kdf :pbkdf2 :digest (%digest-name hash))
                       (%simple password) (%simple salt) iterations length))

(defparameter +cbc-ciphers+
  '((:aes-128-cbc :aes 16) (:aes-192-cbc :aes 24) (:aes-256-cbc :aes 32)
    (:des-ede3-cbc :3des 24)))

(defun %cbc (cipher key iv)
  (let ((entry (or (assoc cipher +cbc-ciphers+)
                   (error 'crypto-protocol:crypto-unsupported
                          :message (format nil "~s is not in the Ironclad backend" cipher)))))
    (unless (= (length key) (third entry))
      (error 'crypto-protocol:crypto-key-error
             :message (format nil "~s needs a ~d-octet key" cipher (third entry))))
    (ironclad:make-cipher (second entry) :mode :cbc :key (%simple key)
                                         :initialization-vector (%simple iv)
                                         :padding :pkcs7)))

(defmethod crypto-protocol:backend-cbc-encrypt ((b ironclad-crypto-backend) cipher key iv
                                                plaintext)
  (ironclad:encrypt-message (%cbc cipher key iv) (%simple plaintext)))

(defmethod crypto-protocol:backend-cbc-decrypt ((b ironclad-crypto-backend) cipher key iv
                                                ciphertext)
  (let ((c (%cbc cipher key iv))
        (ct (%simple ciphertext)))
    (handler-case
        (progn
          (when (or (zerop (length ct))
                    (plusp (mod (length ct) (ironclad:block-length (second (assoc cipher +cbc-ciphers+))))))
            (error "ciphertext is not whole blocks"))
          (%simple (ironclad:decrypt-message c ct)))
      (error ()
        (error 'crypto-protocol:crypto-authentication-error
               :message "CBC decryption failed (bad key or padding)")))))

(defmethod crypto-protocol:backend-derive-public-key ((b ironclad-crypto-backend) key)
  (let ((c (crypto-protocol:key-components key)))
    (case (crypto-protocol:key-algorithm key)
      (:ec
       (let ((ikey (%ironclad-private key)))
         (crypto-protocol:make-public-key
          :ec :curve (getf c :curve)
              :point (getf (ironclad:destructure-private-key ikey) :y))))
      ((:ed25519 :ed448)
       (crypto-protocol:make-public-key
        (crypto-protocol:key-algorithm key)
        :public (getf (ironclad:destructure-private-key
                       (ironclad:make-private-key (crypto-protocol:key-algorithm key)
                                                  :x (getf c :seed)))
                      :y)))
      (t (call-next-method)))))
