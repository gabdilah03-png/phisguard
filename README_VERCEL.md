# Deploy PhishGuard Agent: Vercel + Supabase

## 1. Supabase
1. Buat project (region Singapore).
2. SQL Editor: jalankan database/phishguard_supabase.sql (lewati jika sudah).
3. Connect > Transaction pooler: catat host, port (6543), dan user.

## 2. GitHub
Ekstrak arsip, lalu di dalam folder PhishGuard-Agent:

    git init
    git add .
    git commit -m "Deploy PhishGuard"
    git branch -M main
    git remote add origin https://github.com/USERNAME/phishguard-agent.git
    git push -u origin main

## 3. Vercel
1. Add New > Project, pilih repository tersebut. Framework Preset: Other.
2. Environment Variables: isi DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASS
   (lihat .env.example).
3. Klik Deploy.

## 4. Cek hasil
- Buka https://NAMA-PROJECT.vercel.app/api/history.php, harus "databaseConnected": true.
- Buka halaman utama dan coba scan satu URL, lalu lihat tabel scan_history di Supabase.

## Jika gagal
- Lihat menu Logs di Vercel.
- "password authentication failed": DB_USER harus postgres.PROJECT_REF, cek DB_PASS.
- Variabel diubah setelah deploy: lakukan Redeploy.
- Region Supabase bukan Singapore: ubah "regions" di vercel.json.

Catatan: struktur ini khusus Vercel (file tampilan ada di folder public).
