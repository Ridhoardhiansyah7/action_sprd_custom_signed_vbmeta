
import os
import sys
import subprocess

if len(sys.argv) != 3:
    print("Usage: python get_patch.py <sml.bin> <target.bin>")
    sys.exit(1)

smlname = sys.argv[1]
ubootname = sys.argv[2]

if not os.path.isfile(smlname):
    print(f"Error: SML file not found: {smlname}")
    sys.exit(1)

if not os.path.isfile(ubootname):
    print(f"Error: Target file not found: {ubootname}")
    sys.exit(1)

#os.system(f'chsize.exe "{smlname}"')
subprocess.run(["./chsize", smlname], check=True)

with open(smlname, "rb") as file:
    file.seek(0x30)
    lin1 = file.read(8)
    smllen = int.from_bytes(lin1, byteorder="little")
    smlflen = file.seek(0, os.SEEK_END)

    file.seek(0x200)
    sml = file.read(smllen + 16)
    sml_payload_siz = file.read(8)

    lin1 = file.read(8)
    sml_payload_offset = int.from_bytes(lin1, byteorder="little")

    sml_sig_siz = file.read(8)

    lin1 = file.read(8)
    sml_sig_offset = int.from_bytes(lin1, byteorder="little")

    sml_cert = file.read()

print("SML_A SIZE:")
print(hex(smllen))
print(smlflen)
print(hex(sml_payload_offset))
print(hex(sml_sig_offset))

#os.system(f'chsize.exe "{ubootname}"')
subprocess.run(["./chsize", ubootname], check=True)

with open(ubootname, "rb") as file:
    file.seek(0x30)
    lin1 = file.read(8)
    ubootlen = int.from_bytes(lin1, byteorder="little")
    ubootflen = file.seek(0, os.SEEK_END)

    file.seek(0)
    uboot_header_0 = file.read(48)
    file.read(16)
    uboot = file.read(ubootflen - 64)

print(ubootname + " SIZE:")
print(hex(ubootlen))
print(ubootflen)

uboot_newlen = ubootflen - 0x200 + 8 + smllen
uboot_certlen = ubootlen

sml_payload_offset = ubootflen + 8
sml_sig_offset = sml_sig_offset + ubootflen - 0x200 + 8

output = ubootname + ".patched"

print("The patched Filename is " + output)

with open(output, "wb") as file:
    file.write(uboot_header_0)

    file.write(uboot_newlen.to_bytes(8, byteorder="little"))
    file.write(uboot_certlen.to_bytes(8, byteorder="little"))

    file.write(uboot)
    file.write(b"\x00" * 8)
    file.write(sml)

    file.write(sml_payload_siz)
    file.write(sml_payload_offset.to_bytes(8, byteorder="little"))

    file.write(sml_sig_siz)
    file.write(sml_sig_offset.to_bytes(8, byteorder="little"))

    file.write(sml_cert)

print("OK!")
