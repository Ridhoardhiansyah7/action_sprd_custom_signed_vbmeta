### Custom VBMeta for Unisoc
Pada device unisoc, sebagian besar(BSP android 11) belum ada cara untuk menjalankan vbmeta custom,kecuali jika OEM hp kamu menggunakan private key(.pem) unisoc yg pernah bocor ke public
saat melakukan penandatanganan pada vbmeta nya; Dan juga seringkali kita tidak bisa mematikan verification(`--disable-verification`) saat melakukan flashing vbmeta stock,
sehingga dampak yg terjadi adalah, kita tidak bisa menjalankan beberapa komponent custom(seperti boot,dtbo,dll) dengan bebas dan mudah walaupun bootloader dalam keadaan tidak terkunci;
Patch pada repo ini memungkinkan kamu menjalankan custom signed vbmeta pada Unisoc SC9863A dengan tanpa adanya part yg diverifikasi oleh AVB(Blank vbmeta),sehingga kamu bisa menjalankan
boot,dtbo,dll yg telah di modifikasi bahkan ketika bootloader dalam keadaan terkunci.

### Tested in:
* Realme C11 2021/Narzo 50I (UBoot)
* Samsung A03Core (LK)

### Apa yg dipatch pada UBoot/LK:
Yg di patch pada uboot/LK adalah cert public key yg tertanam di file tsb, khususnya yg ditulis ke fungsi `sprd_get_vboot_key()` dengan cara mengganti cert pub key tsb dengan pub key yg akan kita 
gunakan nantinya untuk melakukan penandatanganan vbmeta custom, berikut flows nya:
* workflow memastikan file yg di perlukan di `/firmware` ada
* workflow memparse stock uboot cert pubkey dari git input atau dari `uboot_log`
* `uboot_patcher` mengganti stock uboot cert pubkey dengan pubkey dari rsa4096_vbmeta.pem yg ada di `/prebuilt`(prosses ini menghasilkan file baru dengan nama `u-boot-patched.bin`)
* tools melakukan bypass sign pada header/DHTB uboot agar verifikasi yg dilakukan `splloader` ke patched `UBoot` / `LK` berhasil(prosses ini menghasilkan file baru dengan nama `u-boot-patched-sign.bin`)
* workflows membuat blank vbmeta,melakukan penandatanganan dan padding
* Workflows memastikan cert pubkey yg ada di `u-boot-patched-sign.bin` sana dengan pubkey yg digunakan untuk menandatangani custom `vbmeta`
* Selesai 

### Bagaimana cara menggunakan workflows nya
* Fork repo ini
* Ganti `u-boot-sign.bin`, `sml-sign.bin`, `vbmeta-sign.bin`, `uboot_log.bin` yg ada di folder /firmware dengan milikmu sendiri,kamu bisa ambil file tsb dari .pac firmware atau gunakan adb untuk mengambil nya di `/dev/block/by-name/`, jangan lupa rename file tsb dengan nama yg sama seperti di repo ini
* Jalankan workflows di tab `Action` pada repo fork kamu, tunggu hingga selesai(sekitar 10 detik), kemudian download Artifact nya
* Setelah di download, extrak dan flash vbmeta dan uboot/lk nya pake fastboot/spd_dump/odin
* Selesai

### Note
* DWYOR
* Pastikan kamu menyimpan stock `u-boot-sign` dan `vbmeta-sign
* Pastikan kamu bisa melepas dan memasang konektor baterai dan tau cara flashing menggunakan spd_dump / research download jika terjadi softbrick setelah melakukan flashing custom vbmeta dan custom bootloader
* Belum di tes pada soc unisoc&versi BSP lainnya
* Bypass sign pada uboot/lk yg digunakan pada repo ini adalah dari [kasnria001](https://github.com/kasnria001/unisoc_secure_boot_bypass) dan [Tomking](https://github.com/TomKing062/unisoc_chipram_signcheck_exploit#patch-pre-verification)
