// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-3.0+

#include "CDVD/MagicGate.h"
#include "CDVD/CDVD.h"
#include "CDVD/des.h"

#include "Host.h"
#include "SaveState.h"

#include "common/Assertions.h"
#include "common/Console.h"
#include "common/StringUtil.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <random>
#include <vector>

// Port of the MagicGate work from PCSX2 PR #4274 (balika011) on top of the current
// CDVD and memory card code. Needs proper testing on real software, so far it's only
// been checked against itself.

namespace MagicGate
{
	namespace
	{
		enum MechaState : u8
		{
			STATE_NONE = 0,
			STATE_READY = 1,
			STATE_KEY_INDEXES_SET = 2,
			STATE_CARD_IV_SEED_SET = 3,
			STATE_CARD_NONCE_SET = 4,
			STATE_CARD_CHALLENGE_GENERATED = 5,
			STATE_CARD_CHALLENGE12_SENT = 6,
			STATE_CARD_CHALLENGE23_SENT = 7,
			STATE_CARD_RESPONSE12_RECEIVED = 8,
			STATE_CARD_RESPONSE3_RECEIVED = 9,
			STATE_CARD_VERIFIED = 10,
			STATE_KELF_HEADER_PARAMS_SET = 11,
			STATE_KELF_HEADER_RECEIVED = 12,
			STATE_KELF_HEADER_VERIFIED = 13,
			STATE_BIT_LENGTH_SENT = 14,
			STATE_KELF_CONTENT_DECRYPT_IN_PROGRESS = 15,
			STATE_DATA_IN_LENGTH_SET = 16,
			STATE_UNK17 = 17,
			STATE_DATA_OUT_LENGTH_SET = 18,
			STATE_KELF_CONTENT_RECEIVED = 19,
			STATE_KELF_CONTENT_DECRYPT_DONE = 20,
			STATE_KBIT1_SENT = 21,
			STATE_KBIT2_SENT = 22,
			STATE_KC1_SENT = 23,
			STATE_KC2_SENT = 24,
			STATE_CRYPTO_IV_SET = 25,
			STATE_CRYPTO_KEY_RECEIVED = 26,
			STATE_CRYPTO_KEYGEN_DONE = 27,
			STATE_CRYPTO_DATA_IN_SIZE_SET = 28,
			STATE_CRYPTO_CRYPT_DONE = 29,
			STATE_CRYPTO_DATA_OUT_SIZE_SET = 30,
			STATE_CRYPTO_DATA_RECVED = 31,
		};

		enum MechaResult : u16
		{
			RESULT_NONE = 0x0,
			RESULT_CARD_CHALLENGE_GENERATED = 0x204,
			RESULT_CARD_VERIFIED = 0x209,
			RESULT_KELF_HEADER_VERIFIED = 0x20C,
			RESULT_KELF_CONTENT_DECRYPTED = 0x213,
			RESULT_FAILED = 0x300,
		};

		static constexpr u32 BIT_BLOCK_ENCRYPTED = 1;
		static constexpr u32 BIT_BLOCK_SIGNED = 2;
		static constexpr u32 DATA_BUFFER_SIZE = 0x800;
		static constexpr u32 MAX_BIT_BLOCKS = 64;
		static constexpr u32 CARD_KEY_SLOTS = 16;

#pragma pack(push, 1)
		struct KELFHeader
		{
			u8 Nonce[16];
			u32 ContentSize;
			u16 HeaderSize;
			u8 SystemType;
			u8 ApplicationType;
			u16 Flags;
			u16 BanCount;
			u32 RegionFlags;
		};
		static_assert(sizeof(KELFHeader) == 0x20);

		struct ConsoleBan
		{
			u8 iLinkID[8];
			u8 consoleID[8];
		};

		struct BitBlock
		{
			u32 Size;
			u32 Flags;
			u8 Signature[8];
		};
		static_assert(sizeof(BitBlock) == 16);

		struct KeyStore
		{
			u8 CardKeyLow[3][8];
			u8 CardKeyHi[3][8];
			u8 CardKey2Low[3][8];
			u8 CardKey2Hi[3][8];
			u8 CardIV[3][8];
			u8 CardIV2[3][8];
			u8 KbitMasterKey[16];
			u8 KcMasterKey[16];
			u8 KbitIv[8];
			u8 KcIv[8];
			u8 icvps2LowKey[16];
			u8 icvps2HiKey[16];
			u8 icvps2LowIV[8];
			u8 icvps2HiIV[8];
			u8 SignatureMasterKey[8];
			u8 SignatureHashKey[8];
			u8 RootSigHashKey[16];
			u8 RootSigMasterKey[8];
			u8 ContentIV[8];
			u8 ContentTableIV[8];
			u8 ChallengeIV[8];
		};
		static_assert(sizeof(KeyStore) == 38 * 8);
#pragma pack(pop)

		struct ProcessedBitBlock
		{
			u32 Size;
			u32 Flags;
			u8 Signature[8];
		};

		// Everything here goes in save states, so no pointers.
		struct MechaRegs
		{
			u8 state;
			u16 result;
			u8 errorcode;
			u8 cardKeySlot;
			u8 cardKeyIndex;
			u8 mode3KeyIndex;
			u8 mode;
			u8 icvps2Key[16];
			u8 memcard_iv[8];
			u8 memcard_seed[8];
			u8 memcard_nonce[8];
			u8 memcard_key[16];
			u8 memcard_random[8];
			u8 memcard_challenge1[8];
			u8 memcard_challenge2[8];
			u8 memcard_challenge3[8];
			u8 memcard_response1[8];
			u8 memcard_response2[8];
			u8 memcard_response3[8];
			u8 CardKey[CARD_KEY_SLOTS][8];
			u16 DataSize;
			u16 data_buffer_offset;
			u8 data_buffer[DATA_BUFFER_SIZE];
			u16 bit_length;
			u16 bit_table_offset;
			u16 data_out_base;
			u16 data_out_offset;
			u8 Kc[16];
			u16 lastBitTable;
			ProcessedBitBlock bitBlocks[MAX_BIT_BLOCKS];
			u8 pub_icvps2[8];
			u8 pub_Kbit[16];
			u8 pub_Kc[16];
			u32 DoneBlocks;
			u16 currentBlockIdx;
			KELFHeader verifiedKelfHeader;
			u8 ContentLastCiphertext[8];
			u8 SignatureLastCiphertext[8];
		};

		struct CardRegs
		{
			u8 iv[8];
			u8 seed[8];
			u8 nonce[8];
			u8 challenge1[8];
			u8 challenge2[8];
			u8 challenge3[8];
			u8 response1[8];
			u8 response2[8];
			u8 response3[8];
			u8 key_select;
		};

		// Which entries of the keystore are used by each key set.
		static constexpr u16 s_card_key_indexes[72] = {
			0x0018, 0xFFFF, 0xFFFF, 0x001C, 0xFFFF, 0xFFFF, 0x0020, 0xFFFF, 0xFFFF, 0x0024, 0xFFFF, 0xFFFF, 0x0028, 0xFFFF, 0xFFFF, 0x002C, 0xFFFF, 0xFFFF,
			0x0030, 0x0048, 0x0060, 0x0034, 0x004C, 0x0064, 0x0038, 0x0050, 0x0068, 0x003C, 0x0054, 0x006C, 0x0040, 0x0058, 0x0070, 0x0044, 0x005C, 0x0074,
			0x0000, 0x1000, 0x1001, 0x0004, 0x1002, 0x1003, 0x0008, 0x1004, 0x1005, 0x000C, 0x1006, 0x1007, 0x0010, 0x1008, 0x1009, 0x0014, 0x100A, 0x100B,
			0x0090, 0x00A8, 0x00A8, 0x0094, 0x00AC, 0x00AC, 0x0098, 0x00B0, 0x00B0, 0x009C, 0x00B4, 0x00B4, 0x00A0, 0x00B8, 0x00B8, 0x00A4, 0x00BC, 0x00BC};
		static constexpr u16 s_kelf_keys_index[4] = {0x110, 0x110, 0xC4, 0x15C};
		static constexpr u16 s_challenge_iv_index = 192;

		// 0: dev, 1: retail, 2: proto?, 3: arcade
		static constexpr int KEY_SET_RETAIL = 1;

		// Card identity of the emulated memory card. Self generated, not a secret.
		static constexpr u8 s_card_keysource[8] = {0xf5, 0x80, 0x95, 0x3c, 0x4c, 0x84, 0xa9, 0xc0};
		// Session key the emulated card hands to the MechaCon.
		static constexpr u8 s_card_session_key[8] = {'M', 'e', 'c', 'h', 'a', 'P', 'w', 'n'};

		static bool s_active = false;
		static KeyStore s_keystore;
		static MechaRegs s_mecha;
		static CardRegs s_card;
		static std::mt19937 s_rng;
	} // namespace

	static void DesEncrypt(const u8* key, u8* data)
	{
		DesContext dc;
		desInit(&dc, key, 8);
		desEncryptBlock(&dc, data, data);
	}

	static void DesDecrypt(const u8* key, u8* data)
	{
		DesContext dc;
		desInit(&dc, key, 8);
		desDecryptBlock(&dc, data, data);
	}

	// Two key triple DES, EDE.
	static void TripleDesEncrypt(const u8* key, u8* data)
	{
		DesEncrypt(key, data);
		DesDecrypt(&key[8], data);
		DesEncrypt(key, data);
	}

	static void TripleDesDecrypt(const u8* key, u8* data)
	{
		DesDecrypt(key, data);
		DesEncrypt(&key[8], data);
		DesDecrypt(key, data);
	}

	static void Xor8(const u8* a, const u8* b, u8* result)
	{
		for (int i = 0; i < 8; i++)
			result[i] = a[i] ^ b[i];
	}

	static void RandomBytes(u8* data, size_t size)
	{
		for (size_t i = 0; i < size; i++)
			data[i] = static_cast<u8>(s_rng());
	}

	static bool LoadKeyBlob(const char* name, u32 size, std::vector<u8>* out)
	{
		std::string hex = Host::GetBaseStringSettingValue(SETTINGS_SECTION, name);
		hex.erase(std::remove_if(hex.begin(), hex.end(), [](char c) { return !std::isxdigit(static_cast<unsigned char>(c)); }), hex.end());
		if (hex.empty())
			return false;

		std::optional<std::vector<u8>> data = StringUtil::DecodeHex(hex);
		if (!data.has_value() || data->size() != size)
		{
			Console.Error("MagicGate: %s should be %u bytes long.", name, size);
			return false;
		}

		*out = std::move(data.value());
		return true;
	}

	static void BuildKeyStore(const std::vector<u8>& keystore, const std::vector<u8>& card_keystore, const std::vector<u8>& keystore_key, int key_set)
	{
		u8* ks = reinterpret_cast<u8*>(&s_keystore);
		u32 out = 0;

		for (int i = 0; i < 18; i++)
		{
			const u16 index = s_card_key_indexes[18 * key_set + i];
			if (index == 0xFFFF)
				std::memset(&ks[out], 0, 8);
			else if (index >= 0x200)
				std::memcpy(&ks[out], &card_keystore[8 * static_cast<u8>(index)], 8);
			else
				std::memcpy(&ks[out], &keystore[index * 2], 8);
			out += 8;
		}

		std::memcpy(&ks[out], &keystore[s_kelf_keys_index[key_set] * 2], 19 * 8);
		out += 19 * 8;

		std::memcpy(&ks[out], &keystore[s_challenge_iv_index * 2], 8);
		out += 8;

		pxAssert(out == sizeof(KeyStore));

		for (u32 i = 0; i < sizeof(KeyStore); i += 8)
			TripleDesDecrypt(keystore_key.data(), &ks[i]);
	}

	static void DeriveIcvps2Key()
	{
		u8 console_id[8];
		u8 ilink_id[8];
		cdvdReadConsoleID(console_id);
		cdvdReadILinkID(ilink_id);

		u8 seed[8];
		Xor8(ilink_id, console_id, seed);

		u8 low[8];
		u8 high[8];
		Xor8(seed, s_keystore.icvps2LowIV, low);
		Xor8(seed, s_keystore.icvps2HiIV, high);
		TripleDesEncrypt(s_keystore.icvps2LowKey, low);
		TripleDesEncrypt(s_keystore.icvps2HiKey, high);

		std::memcpy(s_mecha.icvps2Key, low, 8);
		std::memcpy(&s_mecha.icvps2Key[8], high, 8);
	}

	// Key shared by the card and the MechaCon for a given card identity.
	static void DeriveCardKey(u8 key_index, const u8* card_iv_seed, u8* key)
	{
		u8 master[16];
		std::memcpy(master, s_keystore.CardKeyLow[key_index], 8);
		std::memcpy(&master[8], s_keystore.CardKeyHi[key_index], 8);

		// The PR uses CardKeyLow/Hi for both halves, CardKey2 is left unused. Needs proper testing.
		Xor8(s_keystore.CardIV[key_index], card_iv_seed, key);
		Xor8(s_keystore.CardIV2[key_index], card_iv_seed, &key[8]);
		TripleDesEncrypt(master, key);
		TripleDesEncrypt(master, &key[8]);
	}

	void Reset()
	{
		std::memset(&s_mecha, 0, sizeof(s_mecha));
		std::memset(&s_card, 0, sizeof(s_card));
		std::memset(&s_keystore, 0, sizeof(s_keystore));
		s_rng.seed(std::random_device()());
		s_active = false;

		if (!Host::GetBaseBoolSettingValue(SETTINGS_SECTION, "Enabled", false))
			return;

		std::vector<u8> keystore, card_keystore, keystore_key;
		if (!LoadKeyBlob("Keystore", KEYSTORE_SIZE, &keystore) ||
			!LoadKeyBlob("CardKeystore", CARD_KEYSTORE_SIZE, &card_keystore) ||
			!LoadKeyBlob("KeystoreKey", KEYSTORE_KEY_SIZE, &keystore_key))
		{
			Console.Error("MagicGate: Enabled but the keys are missing or invalid, using the old behaviour.");
			return;
		}

		BuildKeyStore(keystore, card_keystore, keystore_key, KEY_SET_RETAIL);
		DeriveIcvps2Key();
		s_mecha.state = STATE_READY;
		s_active = true;
		Console.WriteLn(Color_StrongGreen, "MagicGate: Using the keys from the settings.");
	}

	bool IsActive()
	{
		return s_active;
	}

	static MechaResult GenerateCardChallenge()
	{
		u8 card_iv_seed[8];
		Xor8(s_mecha.memcard_iv, s_mecha.memcard_seed, card_iv_seed);
		DeriveCardKey(s_mecha.cardKeyIndex, card_iv_seed, s_mecha.memcard_key);

		RandomBytes(s_mecha.memcard_random, sizeof(s_mecha.memcard_random));

		Xor8(s_keystore.ChallengeIV, s_mecha.memcard_random, s_mecha.memcard_challenge1);
		TripleDesEncrypt(s_mecha.memcard_key, s_mecha.memcard_challenge1);

		Xor8(s_mecha.memcard_nonce, s_mecha.memcard_challenge1, s_mecha.memcard_challenge2);
		TripleDesEncrypt(s_mecha.memcard_key, s_mecha.memcard_challenge2);

		Xor8(s_mecha.memcard_iv, s_mecha.memcard_challenge2, s_mecha.memcard_challenge3);
		TripleDesEncrypt(s_mecha.memcard_key, s_mecha.memcard_challenge3);

		return RESULT_CARD_CHALLENGE_GENERATED;
	}

	static MechaResult VerifyCardChallenge()
	{
		u8 rp1[8];
		std::memcpy(rp1, s_mecha.memcard_response1, 8);
		TripleDesDecrypt(s_mecha.memcard_key, rp1);
		Xor8(rp1, s_keystore.ChallengeIV, rp1);
		if (std::memcmp(s_mecha.memcard_nonce, rp1, 8) != 0)
		{
			Console.Error("MagicGate: Invalid card response 1");
			return RESULT_FAILED;
		}

		u8 rp2[8];
		std::memcpy(rp2, s_mecha.memcard_response2, 8);
		TripleDesDecrypt(s_mecha.memcard_key, rp2);
		Xor8(rp2, s_mecha.memcard_response1, rp2);
		if (std::memcmp(s_mecha.memcard_random, rp2, 8) != 0)
		{
			Console.Error("MagicGate: Invalid card response 2");
			return RESULT_FAILED;
		}

		u8 rp3[8];
		std::memcpy(rp3, s_mecha.memcard_response3, 8);
		TripleDesDecrypt(s_mecha.memcard_key, rp3);
		Xor8(s_mecha.memcard_response2, rp3, s_mecha.CardKey[s_mecha.cardKeySlot]);

		return RESULT_CARD_VERIFIED;
	}

	static MechaResult KelfFail(u8 errorcode, const char* reason)
	{
		if (reason)
			Console.Error("MagicGate: %s", reason);
		s_mecha.errorcode = errorcode;
		return RESULT_FAILED;
	}

	static MechaResult DecryptKelfHeader()
	{
		u8* const buf = s_mecha.data_buffer;
		const u32 size = s_mecha.DataSize;

		if (size < sizeof(KELFHeader))
			return KelfFail(0x81, "KELF header too small");

		KELFHeader header;
		std::memcpy(&header, buf, sizeof(header));

		u32 header_size = sizeof(KELFHeader) + sizeof(ConsoleBan) * header.BanCount;
		if (header_size >= size)
			return KelfFail(0x81, "KELF header too small");
		if (header.Flags & 1)
			header_size += buf[header_size] + 1;

		// Header signature, then Kbit and Kc, then the BIT table header.
		if (header_size + 8 + 32 + 8 > size)
			return KelfFail(0x81, "KELF header too small");

		u8 header_signature[8] = {};
		for (u32 i = 0; i < (header_size & ~7u); i += 8)
		{
			Xor8(&buf[i], header_signature, header_signature);
			DesEncrypt(s_keystore.SignatureMasterKey, header_signature);
		}
		DesDecrypt(s_keystore.SignatureHashKey, header_signature);
		DesEncrypt(s_keystore.SignatureMasterKey, header_signature);

		if (std::memcmp(header_signature, &buf[header_size], 8) != 0)
			return KelfFail(0x84, "Invalid KELF header signature");

		if (header.HeaderSize != size)
			return KelfFail(0x81, "Invalid KELF header size");

		// SystemType, ApplicationType and Flags checks are skipped.

		if (s_mecha.mode == 3 && !(header.Flags & 4) && !(header.Flags & 8))
			return KelfFail(0x82, nullptr);

		u8 console_id[8];
		u8 ilink_id[8];
		cdvdReadConsoleID(console_id);
		cdvdReadILinkID(ilink_id);

		for (u32 i = 0; i < header.BanCount; i++)
		{
			ConsoleBan ban;
			std::memcpy(&ban, &buf[sizeof(KELFHeader) + i * sizeof(ConsoleBan)], sizeof(ban));
			if (std::memcmp(ban.iLinkID, ilink_id, 8) == 0 && std::memcmp(ban.consoleID, console_id, 8) == 0)
				return KelfFail(0x85, nullptr);
		}

		u32 offset = header_size + 8;

		// Region check and nonce ban are skipped.

		u8 Kbit[16];
		std::memcpy(Kbit, &buf[offset], 16);
		offset += 16;
		std::memcpy(s_mecha.Kc, &buf[offset], 16);
		offset += 16;

		if (s_mecha.mode == 1 || s_mecha.mode == 3)
		{
			const u8* card_key = s_mecha.CardKey[s_mecha.cardKeySlot];
			DesDecrypt(card_key, Kbit);
			DesDecrypt(card_key, &Kbit[8]);
			DesDecrypt(card_key, s_mecha.Kc);
			DesDecrypt(card_key, &s_mecha.Kc[8]);
		}
		else
		{
			u8 nonce[8];
			Xor8(buf, &buf[8], nonce);

			u8 kek[16];
			Xor8(s_keystore.KbitIv, nonce, kek);
			TripleDesEncrypt(s_keystore.KbitMasterKey, kek);
			Xor8(s_keystore.KcIv, nonce, &kek[8]);
			TripleDesEncrypt(s_keystore.KcMasterKey, &kek[8]);

			TripleDesDecrypt(kek, Kbit);
			TripleDesDecrypt(kek, &Kbit[8]);
			TripleDesDecrypt(kek, s_mecha.Kc);
			TripleDesDecrypt(kek, &s_mecha.Kc[8]);
		}

		// BIT table: 8 byte header and 16 byte blocks, CBC with alternating halves.
		u8* const bit_table = &buf[offset];
		s_mecha.bit_table_offset = static_cast<u16>(offset);

		u8 even_ciphertext[8];
		std::memcpy(even_ciphertext, bit_table, 8);
		TripleDesDecrypt(Kbit, bit_table);
		Xor8(s_keystore.ContentTableIV, bit_table, bit_table);

		const u32 block_count = bit_table[4];
		const u32 bit_length = 8 + 16 * block_count;
		// Two signatures follow the table.
		if (offset + bit_length + 16 > size)
			return KelfFail(0x81, "KELF BIT table too big");

		s_mecha.lastBitTable = 0;
		int signed_blocks = 0;
		for (u32 i = 0; i < block_count; i++)
		{
			u8* const block = &bit_table[8 + i * 16];
			u8* const signature = &block[8];

			u8 odd_ciphertext[8];
			std::memcpy(odd_ciphertext, block, 8);
			TripleDesDecrypt(Kbit, block);
			Xor8(even_ciphertext, block, block);

			std::memcpy(even_ciphertext, signature, 8);
			TripleDesDecrypt(Kbit, signature);
			Xor8(odd_ciphertext, signature, signature);

			BitBlock bit_block;
			std::memcpy(&bit_block, block, sizeof(bit_block));

			if (bit_block.Flags & (BIT_BLOCK_SIGNED | BIT_BLOCK_ENCRYPTED))
			{
				if (s_mecha.lastBitTable >= MAX_BIT_BLOCKS)
					return KelfFail(0x81, "Too many KELF BIT blocks");

				ProcessedBitBlock& out = s_mecha.bitBlocks[s_mecha.lastBitTable++];
				out.Flags = bit_block.Flags;
				out.Size = bit_block.Size;
				std::memcpy(out.Signature, bit_block.Signature, 8);

				if (bit_block.Flags & BIT_BLOCK_SIGNED)
					signed_blocks++;
			}
		}

		if (!signed_blocks)
			return KelfFail(0x81, "No signed KELF BIT block");

		u8 bit_table_signature[8];
		std::memcpy(bit_table_signature, Kbit, 8);
		if (std::memcmp(Kbit, &Kbit[8], 8) != 0)
			Xor8(&Kbit[8], bit_table_signature, bit_table_signature);

		Xor8(s_mecha.Kc, bit_table_signature, bit_table_signature);
		if (std::memcmp(s_mecha.Kc, &s_mecha.Kc[8], 8) != 0)
			Xor8(&s_mecha.Kc[8], bit_table_signature, bit_table_signature);

		for (u32 i = 0; i < block_count * 2 + 1; i++)
			Xor8(&bit_table[i * 8], bit_table_signature, bit_table_signature);

		u8 signature_master_hash_key[16];
		std::memcpy(signature_master_hash_key, s_keystore.SignatureMasterKey, 8);
		std::memcpy(&signature_master_hash_key[8], s_keystore.SignatureHashKey, 8);
		TripleDesEncrypt(signature_master_hash_key, bit_table_signature);

		if (std::memcmp(&bit_table[bit_length], bit_table_signature, 8) != 0)
			return KelfFail(0x84, "Invalid KELF BIT table signature");

		s_mecha.bit_length = static_cast<u16>(bit_length);

		u8 root_signature[8];
		std::memcpy(root_signature, header_signature, 8);
		DesEncrypt(s_keystore.RootSigMasterKey, root_signature);
		Xor8(bit_table_signature, root_signature, root_signature);
		DesEncrypt(s_keystore.RootSigMasterKey, root_signature);
		for (u32 i = 0; i < s_mecha.lastBitTable; i++)
		{
			if (s_mecha.bitBlocks[i].Flags & BIT_BLOCK_SIGNED)
			{
				Xor8(s_mecha.bitBlocks[i].Signature, root_signature, root_signature);
				DesEncrypt(s_keystore.RootSigMasterKey, root_signature);
			}
		}

		u8 root_signature_source[8];
		std::memcpy(root_signature_source, root_signature, 8);

		const bool icvps2_signed = (s_mecha.mode == 1 || s_mecha.mode == 3) && (header.Flags & 2);
		TripleDesDecrypt(icvps2_signed ? s_mecha.icvps2Key : s_keystore.RootSigHashKey, root_signature);

		if (std::memcmp(&bit_table[bit_length + 8], root_signature, 8) != 0)
			return KelfFail(icvps2_signed ? 0x83 : 0x84, "Invalid KELF root signature");

		if (s_mecha.mode == 2 && (header.Flags & 2))
		{
			std::memcpy(s_mecha.pub_icvps2, root_signature_source, 8);
			TripleDesDecrypt(s_mecha.icvps2Key, s_mecha.pub_icvps2);
		}

		if (s_mecha.mode == 2 || s_mecha.mode == 3)
		{
			const u8* key = s_mecha.CardKey[(s_mecha.mode == 2) ? s_mecha.cardKeySlot : s_mecha.mode3KeyIndex];
			std::memcpy(s_mecha.pub_Kbit, Kbit, 16);
			std::memcpy(s_mecha.pub_Kc, s_mecha.Kc, 16);
			DesEncrypt(key, s_mecha.pub_Kbit);
			DesEncrypt(key, &s_mecha.pub_Kbit[8]);
			DesEncrypt(key, s_mecha.pub_Kc);
			DesEncrypt(key, &s_mecha.pub_Kc[8]);
		}

		s_mecha.verifiedKelfHeader = header;
		s_mecha.DoneBlocks = 0;
		s_mecha.currentBlockIdx = 0;
		if (s_mecha.mode == 2 || s_mecha.mode == 3)
		{
			while (s_mecha.currentBlockIdx < s_mecha.lastBitTable &&
				   !(s_mecha.bitBlocks[s_mecha.currentBlockIdx].Flags & BIT_BLOCK_SIGNED))
			{
				s_mecha.currentBlockIdx++;
			}
		}

		return RESULT_KELF_HEADER_VERIFIED;
	}

	static MechaResult DecryptKelfContent()
	{
		if (s_mecha.currentBlockIdx >= s_mecha.lastBitTable || (s_mecha.DataSize & 7) != 0)
			return KelfFail(0x81, "Invalid KELF content block");

		ProcessedBitBlock& block = s_mecha.bitBlocks[s_mecha.currentBlockIdx];

		if (!s_mecha.DoneBlocks)
		{
			std::memcpy(s_mecha.ContentLastCiphertext, s_keystore.ContentIV, 8);
			std::memset(s_mecha.SignatureLastCiphertext, 0, 8);
		}

		if (block.Flags & BIT_BLOCK_ENCRYPTED)
		{
			const int crypto_type = (s_mecha.verifiedKelfHeader.Flags >> 8) & 0xF;
			const int key_count = (s_mecha.verifiedKelfHeader.Flags >> 4) & 0xF;
			if (crypto_type != 1 && crypto_type != 2)
				return KelfFail(0x81, "Unknown KELF content encryption");

			for (u32 pos = 0; pos < s_mecha.DataSize; pos += 8)
			{
				u8* const data = &s_mecha.data_buffer[pos];
				if (crypto_type == 1) // ECB
				{
					if (key_count == 1)
						DesDecrypt(s_mecha.Kc, data);
					else if (key_count == 2)
						TripleDesDecrypt(s_mecha.Kc, data);
				}
				else // CBC
				{
					u8 temp[8];
					std::memcpy(temp, data, 8);
					if (key_count == 1)
						DesDecrypt(s_mecha.Kc, temp);
					else if (key_count == 2)
						TripleDesDecrypt(s_mecha.Kc, temp);

					Xor8(s_mecha.ContentLastCiphertext, temp, temp);
					std::memcpy(s_mecha.ContentLastCiphertext, data, 8);
					std::memcpy(data, temp, 8);
				}

				if (block.Flags & BIT_BLOCK_SIGNED)
					Xor8(data, s_mecha.SignatureLastCiphertext, s_mecha.SignatureLastCiphertext);
			}
		}
		else
		{
			for (u32 pos = 0; pos < s_mecha.DataSize; pos += 8)
			{
				Xor8(&s_mecha.data_buffer[pos], s_mecha.SignatureLastCiphertext, s_mecha.SignatureLastCiphertext);
				DesEncrypt(s_keystore.SignatureMasterKey, s_mecha.SignatureLastCiphertext);
			}
		}
		s_mecha.DoneBlocks += s_mecha.DataSize;

		if (block.Size <= s_mecha.DoneBlocks)
		{
			s_mecha.DoneBlocks = 0;
			if (block.Flags & BIT_BLOCK_ENCRYPTED)
			{
				u8 signature_master_hash_key[16];
				std::memcpy(signature_master_hash_key, s_keystore.SignatureMasterKey, 8);
				std::memcpy(&signature_master_hash_key[8], s_keystore.SignatureHashKey, 8);
				TripleDesEncrypt(signature_master_hash_key, s_mecha.SignatureLastCiphertext);
			}
			else
			{
				DesDecrypt(s_keystore.SignatureHashKey, s_mecha.SignatureLastCiphertext);
				DesEncrypt(s_keystore.SignatureMasterKey, s_mecha.SignatureLastCiphertext);
			}

			if ((block.Flags & BIT_BLOCK_SIGNED) && std::memcmp(block.Signature, s_mecha.SignatureLastCiphertext, 8) != 0)
				return KelfFail(0x84, "Invalid KELF content signature");

			s_mecha.currentBlockIdx++;
			if (s_mecha.mode == 2 || s_mecha.mode == 3)
			{
				while (s_mecha.currentBlockIdx < s_mecha.lastBitTable &&
					   !(s_mecha.bitBlocks[s_mecha.currentBlockIdx].Flags & BIT_BLOCK_SIGNED))
				{
					s_mecha.currentBlockIdx++;
				}
			}
		}

		return RESULT_KELF_CONTENT_DECRYPTED;
	}

	static void ExecuteHandler()
	{
		switch (s_mecha.state)
		{
			case STATE_CARD_NONCE_SET:
				s_mecha.result = GenerateCardChallenge();
				break;

			case STATE_CARD_RESPONSE3_RECEIVED:
				s_mecha.result = VerifyCardChallenge();
				break;

			case STATE_KELF_HEADER_RECEIVED:
				s_mecha.result = DecryptKelfHeader();
				break;

			case STATE_DATA_IN_LENGTH_SET:
			case STATE_KELF_CONTENT_RECEIVED:
				s_mecha.result = DecryptKelfContent();
				break;

			default:
				break;
		}
	}

	bool HandleSCommand(u8 cmd, const u8* param, u8 param_count, u8* result, u8* result_count)
	{
		if (!s_active || cmd < 0x80 || cmd > 0x98 || (cmd >= 0x89 && cmd <= 0x8B))
			return false;

		std::memset(result, 0, 16);
		*result_count = 1;
		result[0] = 0x80;

		auto read_key_half = [&](MechaState expected, const u8* src, MechaState next) {
			if (s_mecha.state == expected && param_count == 0)
			{
				*result_count = 1 + 8;
				result[0] = 0;
				std::memcpy(&result[1], src, 8);
				s_mecha.state = next;
			}
			else
			{
				s_mecha.state = STATE_READY;
			}
		};

		switch (cmd)
		{
			case 0x80: // secrman: __mechacon_auth_0x80
				if (s_mecha.state && param_count == 1)
				{
					s_mecha.state = STATE_READY;
					if (param[0] < 0x10)
						result[0] = 0;
				}
				break;

			case 0x81: // secrman: __mechacon_auth_0x81
				if (s_mecha.state && param_count == 1)
				{
					s_mecha.state = STATE_READY;
					const u8 slot = param[0] & 0x3F;
					const u8 index = (param[0] >> 6) & 3;
					if (slot < CARD_KEY_SLOTS && index != 3)
					{
						s_mecha.cardKeySlot = slot;
						s_mecha.cardKeyIndex = index;
						s_mecha.state = STATE_KEY_INDEXES_SET;
						result[0] = 0;
					}
				}
				break;

			case 0x82: // secrman: __mechacon_auth_0x82
				if (s_mecha.state == STATE_KEY_INDEXES_SET && param_count == 16)
				{
					std::memcpy(s_mecha.memcard_iv, param, 8);
					std::memcpy(s_mecha.memcard_seed, &param[8], 8);
					s_mecha.state = STATE_CARD_IV_SEED_SET;
					result[0] = 0;
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x83: // secrman: __mechacon_auth_0x83
				if (s_mecha.state == STATE_CARD_IV_SEED_SET && param_count == 8)
				{
					std::memcpy(s_mecha.memcard_nonce, param, 8);
					s_mecha.state = STATE_CARD_NONCE_SET;
					ExecuteHandler();
					result[0] = 0;
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x84: // secrman: __mechacon_auth_0x84
				if (s_mecha.state == STATE_CARD_CHALLENGE_GENERATED && param_count == 0)
				{
					*result_count = 1 + 8 + 4;
					result[0] = 0;
					std::memcpy(&result[1], s_mecha.memcard_challenge1, 8);
					std::memcpy(&result[9], s_mecha.memcard_challenge2, 4);
					s_mecha.state = STATE_CARD_CHALLENGE12_SENT;
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x85: // secrman: __mechacon_auth_0x85
				if (s_mecha.state == STATE_CARD_CHALLENGE12_SENT && param_count == 0)
				{
					*result_count = 1 + 4 + 8;
					result[0] = 0;
					std::memcpy(&result[1], &s_mecha.memcard_challenge2[4], 4);
					std::memcpy(&result[5], s_mecha.memcard_challenge3, 8);
					s_mecha.state = STATE_CARD_CHALLENGE23_SENT;
				}
				break;

			case 0x86: // secrman: __mechacon_auth_0x86
				if (s_mecha.state == STATE_CARD_CHALLENGE23_SENT && param_count == 16)
				{
					std::memcpy(s_mecha.memcard_response1, param, 8);
					std::memcpy(s_mecha.memcard_response2, &param[8], 8);
					s_mecha.state = STATE_CARD_RESPONSE12_RECEIVED;
					result[0] = 0;
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x87: // secrman: __mechacon_auth_0x87
				if (s_mecha.state == STATE_CARD_RESPONSE12_RECEIVED && param_count == 8)
				{
					std::memcpy(s_mecha.memcard_response3, param, 8);
					s_mecha.state = STATE_CARD_RESPONSE3_RECEIVED;
					ExecuteHandler();
					result[0] = 0;
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x88: // secrman: __mechacon_auth_0x88
				if (s_mecha.state == STATE_CARD_VERIFIED && param_count == 0)
					result[0] = 0;
				break;

			case 0x8C:
				ExecuteHandler();
				s_mecha.result = RESULT_NONE;
				s_mecha.state = STATE_READY;
				result[0] = 0;
				break;

			case 0x8D: // sceMgWriteData
				if (param_count &&
					(s_mecha.state == STATE_KELF_HEADER_PARAMS_SET || s_mecha.state == STATE_DATA_IN_LENGTH_SET ||
						s_mecha.state == STATE_CRYPTO_DATA_IN_SIZE_SET) &&
					s_mecha.data_buffer_offset + param_count <= DATA_BUFFER_SIZE)
				{
					std::memcpy(&s_mecha.data_buffer[s_mecha.data_buffer_offset], param, param_count);
					s_mecha.data_buffer_offset += param_count;
					if (s_mecha.DataSize <= s_mecha.data_buffer_offset)
					{
						switch (s_mecha.state)
						{
							case STATE_KELF_HEADER_PARAMS_SET:
								s_mecha.state = STATE_KELF_HEADER_RECEIVED;
								ExecuteHandler();
								break;
							case STATE_DATA_IN_LENGTH_SET:
								s_mecha.state = STATE_KELF_CONTENT_RECEIVED;
								ExecuteHandler();
								break;
							case STATE_CRYPTO_DATA_IN_SIZE_SET:
								s_mecha.state = STATE_CRYPTO_DATA_RECVED;
								ExecuteHandler();
								break;
							default:
								break;
						}
					}
					result[0] = 0;
				}
				break;

			case 0x8E: // sceMgReadData, no status byte
				if (param_count == 0 &&
					(s_mecha.state == STATE_BIT_LENGTH_SENT || s_mecha.state == STATE_DATA_OUT_LENGTH_SET ||
						s_mecha.state == STATE_CRYPTO_DATA_OUT_SIZE_SET))
				{
					const u32 pos = s_mecha.data_out_base + s_mecha.data_out_offset;
					u32 len = std::min<u32>(s_mecha.DataSize - s_mecha.data_out_offset, 16);
					len = std::min<u32>(len, DATA_BUFFER_SIZE - std::min(pos, DATA_BUFFER_SIZE));
					*result_count = static_cast<u8>(len);
					std::memcpy(result, &s_mecha.data_buffer[pos], len);
					s_mecha.data_out_offset += static_cast<u16>(len);

					if (s_mecha.DataSize <= s_mecha.data_out_offset)
					{
						switch (s_mecha.state)
						{
							case STATE_BIT_LENGTH_SENT:
								s_mecha.state = STATE_KELF_CONTENT_DECRYPT_IN_PROGRESS;
								break;
							case STATE_DATA_OUT_LENGTH_SET:
								s_mecha.state = (s_mecha.currentBlockIdx >= s_mecha.lastBitTable) ?
													STATE_READY :
													STATE_KELF_CONTENT_DECRYPT_IN_PROGRESS;
								break;
							case STATE_CRYPTO_DATA_OUT_SIZE_SET:
								s_mecha.state = STATE_CRYPTO_KEYGEN_DONE;
								break;
							default:
								break;
						}
					}
				}
				else
				{
					*result_count = 0;
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x8F: // secrman: __mechacon_auth_0x8F
				if (param_count)
					break;
				switch (s_mecha.state)
				{
					case STATE_CARD_NONCE_SET:
					case STATE_CARD_CHALLENGE_GENERATED:
						if (s_mecha.result == RESULT_CARD_CHALLENGE_GENERATED)
						{
							s_mecha.state = STATE_CARD_CHALLENGE_GENERATED;
							result[0] = 0;
						}
						break;

					case STATE_CARD_RESPONSE3_RECEIVED:
					case STATE_CARD_VERIFIED:
						if (s_mecha.result == RESULT_CARD_VERIFIED)
						{
							s_mecha.state = STATE_CARD_VERIFIED;
							result[0] = 0;
						}
						break;

					case STATE_KELF_HEADER_RECEIVED:
					case STATE_KELF_HEADER_VERIFIED:
						if (s_mecha.result == RESULT_KELF_HEADER_VERIFIED)
						{
							s_mecha.state = STATE_KELF_HEADER_VERIFIED;
							result[0] = 0;
						}
						else if (s_mecha.result == RESULT_FAILED)
						{
							s_mecha.state = STATE_READY;
							result[0] = s_mecha.errorcode;
						}
						break;

					case STATE_DATA_IN_LENGTH_SET:
					case STATE_UNK17:
					case STATE_KELF_CONTENT_RECEIVED:
						if (s_mecha.result == RESULT_KELF_CONTENT_DECRYPTED)
						{
							if (s_mecha.mode == 2 || s_mecha.mode == 3)
							{
								s_mecha.state = (s_mecha.currentBlockIdx >= s_mecha.lastBitTable) ?
													STATE_KELF_CONTENT_DECRYPT_DONE :
													STATE_KELF_CONTENT_DECRYPT_IN_PROGRESS;
							}
							else
							{
								s_mecha.state = STATE_UNK17;
							}
							result[0] = 0;
						}
						else if (s_mecha.result == RESULT_FAILED)
						{
							s_mecha.state = STATE_READY;
							result[0] = s_mecha.errorcode;
						}
						break;

					default:
						break;
				}
				break;

			case 0x90: // sceMgWriteHeaderStart
				if (s_mecha.state && param_count == 5)
				{
					s_mecha.mode = param[0];
					s_mecha.DataSize = param[1] | (param[2] << 8);
					s_mecha.cardKeySlot = param[3];
					s_mecha.mode3KeyIndex = param[4];
					s_mecha.data_buffer_offset = 0;
					s_mecha.state = STATE_READY;

					// The PR allows slot 0x10 here, we only have 16 slots. Needs proper testing.
					if (s_mecha.mode <= 3 && s_mecha.DataSize <= DATA_BUFFER_SIZE &&
						(s_mecha.mode == 0 ||
							(s_mecha.cardKeySlot < CARD_KEY_SLOTS &&
								(s_mecha.mode == 1 || s_mecha.mode == 2 || s_mecha.mode3KeyIndex < CARD_KEY_SLOTS))))
					{
						s_mecha.state = STATE_KELF_HEADER_PARAMS_SET;
						result[0] = 0;
					}
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x91: // sceMgReadBITLength
				if (s_mecha.state == STATE_KELF_HEADER_VERIFIED && param_count == 0)
				{
					*result_count = 3;
					result[0] = 0;
					result[1] = static_cast<u8>(s_mecha.bit_length);
					result[2] = static_cast<u8>(s_mecha.bit_length >> 8);
					s_mecha.DataSize = s_mecha.bit_length;
					s_mecha.data_out_base = s_mecha.bit_table_offset;
					s_mecha.data_out_offset = 0;
					s_mecha.state = STATE_BIT_LENGTH_SENT;
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x92: // sceMgWriteDatainLength
				if (s_mecha.state == STATE_KELF_CONTENT_DECRYPT_IN_PROGRESS && param_count == 2 &&
					s_mecha.currentBlockIdx < s_mecha.lastBitTable)
				{
					s_mecha.DataSize = param[0] | (param[1] << 8);
					const u32 remaining = s_mecha.bitBlocks[s_mecha.currentBlockIdx].Size - s_mecha.DoneBlocks;
					if (s_mecha.DataSize == std::min<u32>(remaining, DATA_BUFFER_SIZE))
					{
						s_mecha.data_buffer_offset = 0;
						s_mecha.state = STATE_DATA_IN_LENGTH_SET;
						result[0] = 0;
					}
				}
				else
				{
					s_mecha.state = STATE_READY;
				}
				break;

			case 0x93: // sceMgWriteDataoutLength
				if (s_mecha.state == STATE_UNK17 && param_count == 2 && (param[0] | (param[1] << 8)) == s_mecha.DataSize)
				{
					s_mecha.data_out_base = 0;
					s_mecha.data_out_offset = 0;
					s_mecha.state = STATE_DATA_OUT_LENGTH_SET;
					result[0] = 0;
				}
				break;

			case 0x94: // sceMgReadKbit - first half of the BIT key
				read_key_half(STATE_KELF_CONTENT_DECRYPT_DONE, s_mecha.pub_Kbit, STATE_KBIT1_SENT);
				break;

			case 0x95: // sceMgReadKbit2 - second half of the BIT key
				read_key_half(STATE_KBIT1_SENT, &s_mecha.pub_Kbit[8], STATE_KBIT2_SENT);
				break;

			case 0x96: // sceMgReadKcon - first half of the content key
				read_key_half(STATE_KBIT2_SENT, s_mecha.pub_Kc, STATE_KC1_SENT);
				break;

			case 0x97: // sceMgReadKcon2 - second half of the content key
				read_key_half(STATE_KC1_SENT, &s_mecha.pub_Kc[8],
					(s_mecha.mode == 2 && (s_mecha.verifiedKelfHeader.Flags & 2)) ? STATE_KC2_SENT : STATE_READY);
				break;

			case 0x98: // sceMgReadICVPS2
				read_key_half(STATE_KC2_SENT, s_mecha.pub_icvps2, STATE_READY);
				break;

			default:
				break;
		}

		return true;
	}

	void CardReset()
	{
		s_card.key_select = 0;
	}

	void CardSelectKey(u8 param)
	{
		s_card.key_select = param;
	}

	static void CardCopyOut(const u8* src, u8* data)
	{
		for (int i = 0; i < 8; i++)
			data[i] = src[7 - i];
	}

	static void CardGenerateResponse()
	{
		// The card key is derived the same way the MechaCon does it, for the key index it asked for.
		// A real card stores its own keys, the F7 key select is only logged for now. Needs proper testing.
		u8 key[16];
		DeriveCardKey(s_mecha.cardKeyIndex, s_card_keysource, key);
		DevCon.WriteLn("MagicGate: Card response, key index %u, card key select %u", s_mecha.cardKeyIndex, s_card.key_select);

		u8 challenge1[8];
		std::memcpy(challenge1, s_card.challenge1, 8);
		TripleDesDecrypt(key, challenge1);
		u8 random[8];
		Xor8(challenge1, s_keystore.ChallengeIV, random);

		// Challenges 2 and 3 would let the card verify the console, we trust it.

		Xor8(s_card.nonce, s_keystore.ChallengeIV, s_card.response1);
		TripleDesEncrypt(key, s_card.response1);

		Xor8(random, s_card.response1, s_card.response2);
		TripleDesEncrypt(key, s_card.response2);

		Xor8(s_card_session_key, s_card.response2, s_card.response3);
		TripleDesEncrypt(key, s_card.response3);
	}

	bool CardRead(u8 mode, u8* data)
	{
		if (!s_active)
			return false;

		switch (mode)
		{
			case 0x01: // iv, starts a new authentication
				RandomBytes(s_card.iv, 8);
				RandomBytes(s_card.nonce, 8);
				Xor8(s_card_keysource, s_card.iv, s_card.seed);
				CardCopyOut(s_card.iv, data);
				return true;
			case 0x02: // seed
				CardCopyOut(s_card.seed, data);
				return true;
			case 0x04: // nonce
				CardCopyOut(s_card.nonce, data);
				return true;
			case 0x0f: // response 1
				CardGenerateResponse();
				CardCopyOut(s_card.response1, data);
				return true;
			case 0x11: // response 2
				CardCopyOut(s_card.response2, data);
				return true;
			case 0x13: // response 3
				CardCopyOut(s_card.response3, data);
				return true;
			default:
				return false;
		}
	}

	bool CardWrite(u8 mode, const u8* data)
	{
		if (!s_active)
			return false;

		u8* dst;
		switch (mode)
		{
			case 0x06:
				dst = s_card.challenge3;
				break;
			case 0x07:
				dst = s_card.challenge2;
				break;
			case 0x0b:
				dst = s_card.challenge1;
				break;
			default:
				return false;
		}

		for (int i = 0; i < 8; i++)
			dst[7 - i] = data[i];
		return true;
	}

	bool DoState(SaveStateBase& sw)
	{
		sw.Freeze(s_mecha);
		sw.Freeze(s_card);
		return sw.IsOkay();
	}
} // namespace MagicGate
