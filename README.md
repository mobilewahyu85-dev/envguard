# EnvGuard

Lightweight zero-dependency Python CLI auditor untuk menjaga keamanan file `.env` dan mencegah kebocoran API key/token ke Git repository.

## Fitur
- **Secret Detection**: Deteksi pola API key/token (Telegram Bot Token, OpenRouter, OpenAI, GitHub, Google, AWS, Private Key) serta assignment hardcoded sensitif.
- **Masked Output**: Semua secret yang ditemukan otomatis disamarkan (`xxxx...xxxx`) agar aman saat ditampilkan atau di-screenshot.
- **`.gitignore` & Sync Check**: Memastikan `.env` terdaftar di `.gitignore` dan membandingkan key antara `.env` vs `.env.example`.
- **Git Pre-commit Hook**: Memblokir `git commit` secara otomatis jika terdeteksi potensi kebocoran secret.

## Penggunaan

Scan folder proyek:
    python3 envguard.py /path/ke/proyek

Ikut scan isi file `.env`:
    python3 envguard.py /path/ke/proyek --include-env

Pasang pre-commit hook ke repository Git:
    ./install_hook.sh /path/ke/proyek
