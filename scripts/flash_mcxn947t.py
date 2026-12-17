#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
# SPDX-License-Identifier: Apache-2.0

"""Flash a standalone CPU0 binary on FRDM-MCXN947T using pyOCD."""

import argparse
from pathlib import Path

from pyocd.core.helpers import ConnectHelper
from pyocd.flash.file_programmer import FileProgrammer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Zephyr .bin file")
    parser.add_argument("--probe", help="MCU-Link probe serial number")
    args = parser.parse_args()
    if not args.image.is_file() or args.image.suffix != ".bin":
        parser.error("image must be an existing .bin file")

    session = ConnectHelper.session_with_chosen_probe(
        unique_id=args.probe, target_override="mcxn947t", frequency=1000000
    )
    if session is None:
        parser.error("no debug probe selected")

    with session:
        target = session.target
        target.reset_and_halt()
        core = target.selected_core
        names = core.core_registers.by_name

        # NXP MCXN947T_DFP 26.09.00 may halt after application MPU/stack setup.
        # Clear MPU_CTRL and SysTick CTRL in both security states before flashing.
        for address in (0xE000ED94, 0xE002ED94, 0xE000E010, 0xE002E010):
            target.write32(address, 0)
        for name in (
            "control", "control_s", "control_ns",
            "msplim_s", "msplim_ns", "psplim_s", "psplim_ns",
            "basepri", "basepri_s", "basepri_ns",
            "faultmask", "faultmask_s", "faultmask_ns",
        ):
            if name in names:
                core.write_core_register(name, 0)
        core.write_core_register("primask", 1)
        target.flush()
        FileProgrammer(session).program(str(args.image), base_address=0)
        target.reset()


if __name__ == "__main__":
    main()
