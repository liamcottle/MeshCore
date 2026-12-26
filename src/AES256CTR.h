#pragma once

#include <MeshCore.h>
#include <stdint.h>

#define CIPHER_TYPE_AES_256_CTR         0x01
#define CIPHER_AES_256_CTR_MAC_SIZE     8
#define CIPHER_AES_256_CTR_HEADER_SIZE  (1 + CIPHER_AES_256_CTR_MAC_SIZE)

namespace mesh {

/**
 * \brief AES-256-CTR + HMAC-SHA256 peer encryption (SIV style: the MAC of the plaintext is the CTR IV)
*/
class AES256CTR {
public:
  /**
   * \brief encrypts 'src' into 'dest', in the format decrypt() expects.
   * \returns total length of bytes in 'dest'
  */
  static int encrypt(const uint8_t* shared_secret, const uint8_t* receiver_pub_key, uint8_t payload_type, uint8_t* dest, const uint8_t* src, int src_len);

  /**
   * \brief decrypts and verifies 'src' into 'dest', using keys derived with HKDF from 'shared_secret' and 'receiver_pub_key'.
   * 'src' is: [CIPHER_TYPE_AES_256_CTR][MAC (8)][ciphertext].
   * \returns zero if not AES-256-CTR, or the MAC is invalid, otherwise the length of decrypted bytes in 'dest'
  */
  static int decrypt(const uint8_t* shared_secret, const uint8_t* receiver_pub_key, uint8_t payload_type, uint8_t* dest, const uint8_t* src, int src_len);
};

}
