// ============================================================================
//  3DS-LWO  -  Copyright (c) 2026 Sonalpt.  All rights reserved.
//  PROPRIETARY - NOT OPEN SOURCE.  See LICENSE.txt.
// ============================================================================
#pragma once
#include <CTRPluginFramework.hpp>

// Plugin hotkeys for every title built from this source (NSMB2 and future games):
// ZL counts as L and ZR counts as R, so a worn-out L/R button (user, 2026-11-23) can be
// replaced by the New 3DS's ZL/ZR. Same rule as the MPSR binary patch
// (tools/patch_mpsr_zlzr.py). On an original 3DS ZL/ZR never fire, so nothing changes.
namespace LWO {
namespace Hotkey {
    inline u32 Fold(u32 k) {
        using CTRPluginFramework::Key;
        if (k & (u32)Key::ZL) k |= (u32)Key::L;
        if (k & (u32)Key::ZR) k |= (u32)Key::R;
        return k;
    }
    // Same semantics as Controller::IsKeysPressed / IsKeysDown, with ZL/ZR folded in.
    inline bool Pressed(u32 keys) {
        using CTRPluginFramework::Controller;
        const u32 down = Fold(Controller::GetKeysPressed());
        const u32 all  = Fold(Controller::GetKeysDown(true));
        return (down & keys) && (all & keys) == keys;
    }
    inline bool Down(u32 keys) {
        using CTRPluginFramework::Controller;
        return (Fold(Controller::GetKeysDown(false)) & keys) == keys;
    }
}
}
