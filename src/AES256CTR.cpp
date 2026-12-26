#include "AES256CTR.h"
#include <AES.h>
#include <CTR.h>
#include <HKDF.h>
#include <SHA256.h>
#include <string.h>

namespace mesh {

#define AES_256_KEY_SIZE  32

// HKDF info labels
static const char ENC_KEY_LABEL[] = "MeshCore-AES256CTR-enc";
static const char MAC_KEY_LABEL[] = "MeshCore-AES256CTR-mac";

// derives a key from the shared secret with HKDF-SHA256 (RFC 5869).
// salt is the receiver's public key so each direction uses different keys.
// info is a unique label so the encryption and mac keys are different.
// NOTE: don't reuse one HKDF object for both keys, its extract() doesn't restart the output for a new info label
static void deriveKey(const uint8_t* shared_secret, const uint8_t* receiver_pub_key, const char* label, uint8_t* key) {
  hkdf<SHA256>(key, AES_256_KEY_SIZE, shared_secret, PUB_KEY_SIZE, receiver_pub_key, PUB_KEY_SIZE, label, strlen(label));
}

// the MAC covers the cipher type, payload type and plaintext.
// it is also used as the counter IV, so a nonce is not needed
static void calcMAC(const uint8_t* mac_key, uint8_t payload_type, const uint8_t* plaintext, int plaintext_len, uint8_t* mac) {
  uint8_t header[] = { CIPHER_TYPE_AES_256_CTR, payload_type };
  SHA256 sha;
  sha.resetHMAC(mac_key, AES_256_KEY_SIZE);
  sha.update(header, sizeof(header));
  sha.update(plaintext, plaintext_len);
  sha.finalizeHMAC(mac_key, AES_256_KEY_SIZE, mac, CIPHER_AES_256_CTR_MAC_SIZE);
}

// counter block is: [iv (8 bytes)][big-endian block counter (8 bytes), starting at zero].
// the same operation both encrypts and decrypts.
static void applyKeystream(const uint8_t* enc_key, const uint8_t* iv, uint8_t* dest, const uint8_t* src, int len) {
  uint8_t counter[CIPHER_BLOCK_SIZE] = { 0 };
  memcpy(counter, iv, CIPHER_AES_256_CTR_MAC_SIZE);

  CTR<AES256> ctr;
  ctr.setKey(enc_key, AES_256_KEY_SIZE);
  ctr.setIV(counter, CIPHER_BLOCK_SIZE);
  ctr.setCounterSize(CIPHER_BLOCK_SIZE - CIPHER_AES_256_CTR_MAC_SIZE);
  ctr.encrypt(dest, src, len);
}

int AES256CTR::encrypt(const uint8_t* shared_secret, const uint8_t* receiver_pub_key, uint8_t payload_type, uint8_t* dest, const uint8_t* src, int src_len) {
  // derive encryption and mac keys
  uint8_t enc_key[AES_256_KEY_SIZE], mac_key[AES_256_KEY_SIZE];
  deriveKey(shared_secret, receiver_pub_key, ENC_KEY_LABEL, enc_key);
  deriveKey(shared_secret, receiver_pub_key, MAC_KEY_LABEL, mac_key);

  uint8_t* mac = &dest[1];
  uint8_t* ciphertext = &dest[CIPHER_AES_256_CTR_HEADER_SIZE];

  // include cipher type
  dest[0] = CIPHER_TYPE_AES_256_CTR;

  // calculate mac
  calcMAC(mac_key, payload_type, src, src_len, mac);

  // encrypt plaintext
  applyKeystream(enc_key, mac, ciphertext, src, src_len);

  // forget keys
  clean(enc_key);
  clean(mac_key);

  return CIPHER_AES_256_CTR_HEADER_SIZE + src_len;
}

int AES256CTR::decrypt(const uint8_t* shared_secret, const uint8_t* receiver_pub_key, uint8_t payload_type, uint8_t* dest, const uint8_t* src, int src_len) {
  // ensure enough bytes provided
  if (src_len <= CIPHER_AES_256_CTR_HEADER_SIZE) {
    MESH_DEBUG_PRINTLN("AES256CTR::decrypt src_len too short");
    return 0;
  }

  // ensure cipher type is expected
  if (src[0] != CIPHER_TYPE_AES_256_CTR) {
    MESH_DEBUG_PRINTLN("AES256CTR::decrypt unexpected cipher type");
    return 0;
  }

  // derive encryption and mac keys
  uint8_t enc_key[AES_256_KEY_SIZE], mac_key[AES_256_KEY_SIZE];
  deriveKey(shared_secret, receiver_pub_key, ENC_KEY_LABEL, enc_key);
  deriveKey(shared_secret, receiver_pub_key, MAC_KEY_LABEL, mac_key);

  // extract mac, ciphertext and plaintext length
  const uint8_t* received_mac = &src[1];
  const uint8_t* ciphertext = &src[CIPHER_AES_256_CTR_HEADER_SIZE];
  int plaintext_len = src_len - CIPHER_AES_256_CTR_HEADER_SIZE;

  // the mac is calculated over the plaintext, so we must decrypt before we can verify it
  applyKeystream(enc_key, received_mac, dest, ciphertext, plaintext_len);

  // calculate the expected mac
  uint8_t expected_mac[CIPHER_AES_256_CTR_MAC_SIZE];
  calcMAC(mac_key, payload_type, dest, plaintext_len, expected_mac);

  // forget keys
  clean(enc_key);
  clean(mac_key);

  // ensure mac is valid
  if (!secure_compare(expected_mac, received_mac, CIPHER_AES_256_CTR_MAC_SIZE)) {
    MESH_DEBUG_PRINTLN("AES256CTR::decrypt invalid mac");
    return 0; // invalid MAC
  }

  return plaintext_len;
}

}
