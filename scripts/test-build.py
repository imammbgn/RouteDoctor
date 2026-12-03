#!/usr/bin/env python3
"""Check Linux artifact names using ELF headers and a stub Cargo build."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ArtifactNames(unittest.TestCase):
    def test_elf_class_byte_order_and_machine(self):
        cases = [
            (2, "little", 62, "amd64"),
            (2, "little", 183, "arm64"),
            (1, "little", 62, "elf-62-0101"),
            (2, "big", 183, "elf-183-0202"),
            (2, "big", 62, "elf-62-0202"),
            (1, "little", 3, "elf-3-0101"),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            shutil.copy(Path(__file__).with_name("build.sh"), root / "scripts")
            (root / "bin").mkdir()
            cargo = root / "bin/cargo"
            cargo.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            cargo.chmod(0o755)
            (root / "target/release").mkdir(parents=True)
            env = {**os.environ, "PATH": str(root / "bin") + os.pathsep + os.environ["PATH"]}
            for cls, byte_order, machine, name in cases:
                with self.subTest(name=name):
                    binary = bytearray(64)
                    binary[:6] = b"\x7fELF" + bytes((cls, 1 if byte_order == "little" else 2))
                    binary[18:20] = machine.to_bytes(2, byte_order)
                    (root / "target/release/routedoctor").write_bytes(binary)
                    subprocess.run(["sh", str(root / "scripts/build.sh"), "linux"], env=env, check=True)
                    self.assertEqual((root / f"dist/routedoctor-linux-{name}").read_bytes(), binary)


if __name__ == "__main__":
    unittest.main()
