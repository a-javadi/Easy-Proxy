# Third-Party Components

## WinDivert 2.2.2

- **Project:** WinDivert (Windows Packet Divert) by basil00
- **Homepage:** https://reqrypt.org/windivert.html
- **Repository:** https://github.com/basil00/WinDivert
- **License:** Dual-licensed under GNU Lesser General Public License v3 (LGPLv3) or GNU General Public License v2 (GPLv2).
- **Usage in Easy-Proxy:** Easy-Proxy dynamically loads the official, unmodified signed binaries (`WinDivert.dll` and `WinDivert64.sys`) at runtime from the application directory. Under LGPLv3, users may replace `WinDivert.dll` with a compatible version.
- **Distribution:** Ship `WinDivert.dll`, `WinDivert64.sys`, and the WinDivert `LICENSE` file alongside the application executable.
