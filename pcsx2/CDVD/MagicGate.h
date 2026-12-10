// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-3.0+

#pragma once

#include "common/Pcsx2Defs.h"

class SaveStateBase;

// MagicGate emulation for the MechaCon side (S-commands 0x80-0x98) and the
// memory card side of the card authentication.
// Based on the reverse engineering work in PCSX2 PR #4274 by balika011.
// Only active when the user provided the keys from their own console in the
// BIOS settings, otherwise the old behaviour is kept.
namespace MagicGate
{
	// Key blobs, as stored in the settings (hex encoded).
	static constexpr const char* SETTINGS_SECTION = "MagicGate";
	static constexpr u32 KEYSTORE_SIZE = 0x400;
	static constexpr u32 CARD_KEYSTORE_SIZE = 0x60;
	static constexpr u32 KEYSTORE_KEY_SIZE = 0x10;

	// Reads the keys from the settings and resets the state, called on CDVD reset.
	void Reset();
	bool IsActive();

	// MechaCon S-command. Returns false when MagicGate isn't active or the command isn't ours.
	bool HandleSCommand(u8 cmd, const u8* param, u8 param_count, u8* result, u8* result_count);

	// Memory card side, data is in wire order.
	void CardReset();
	void CardSelectKey(u8 param);
	bool CardRead(u8 mode, u8* data);
	bool CardWrite(u8 mode, const u8* data);

	bool DoState(SaveStateBase& sw);

	// Local MagicGate state, not upstream: DoState() makes our savestates incompatible with official builds.
	// Marks the version written to savestates, so neither build loads the other's.
	static constexpr u32 SAVE_VERSION_MARK = 0x0001;
	static constexpr u32 LocalSaveVersion(u32 upstream_version)
	{
		return upstream_version | SAVE_VERSION_MARK;
	}
} // namespace MagicGate
