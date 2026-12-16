
/* =====================================
   PHISHGUARD AGENT
   TAHAP 5 - URL ANALYZER & RULE ENGINE
===================================== */

// Mengambil elemen HTML
const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");

const resultCard = document.getElementById("resultCard");
const resultMessage = document.getElementById("resultMessage");
const resultDetails = document.getElementById("resultDetails");

const historyList = document.getElementById("historyList");
const dbStatusBadge = document.getElementById("dbStatusBadge");

// Menyelesaikan URL dasar API relatif terhadap lokasi file script.js
const API_BASE_URL = (function() {
    if (document.currentScript && document.currentScript.src) {
        return new URL("api/", document.currentScript.src).href;
    }
    return "../api/";
})();

function isHttpContext() {
    return window.location.protocol === "http:" || window.location.protocol === "https:";
}


// =====================================
// 1. DATA REFERENSI PHISHING
// =====================================

// Hanya masukkan URL yang telah diverifikasi sebagai phishing aktual.
const KNOWN_PHISHING_URLS = [];

// URL khusus untuk menguji deteksi Google Safe Browsing, bukan database phishing aktual.
const PHISHING_TEST_URLS = [
    "http://testsafebrowsing.appspot.com/s/phishing.html",
    "https://testsafebrowsing.appspot.com/s/phishing.html"
];

// URL khusus untuk menguji deteksi malware Google Safe Browsing.
const MALWARE_TEST_URLS = [
    "http://testsafebrowsing.appspot.com/s/malware.html",
    "https://testsafebrowsing.appspot.com/s/malware.html"
];


// =====================================
// 2. VALIDASI URL
// =====================================

function validateURL(input) {
    let url = input.trim();

    if (url === "") {
        return {
            valid: false,
            message: "Silakan masukkan alamat website terlebih dahulu."
        };
    }

    // Menambahkan HTTPS jika protokol belum ditulis
    if (!/^https?:\/\//i.test(url)) {
        url = "https://" + url;
    }

    try {
        const parsedURL = new URL(url);

        if (
            parsedURL.protocol !== "http:" &&
            parsedURL.protocol !== "https:"
        ) {
            return {
                valid: false,
                message: "Protokol URL tidak diperbolehkan."
            };
        }

        if (
            !parsedURL.hostname ||
            !parsedURL.hostname.includes(".")
        ) {
            return {
                valid: false,
                message: "Nama domain tidak valid."
            };
        }

        return {
            valid: true,
            url: parsedURL.href,
            hostname: parsedURL.hostname
        };

    } catch (error) {
        return {
            valid: false,
            message: "Format URL tidak valid. Periksa kembali alamat website."
        };
    }
}


// =====================================
// NORMALISASI URL UNTUK PENCOCOKAN
// =====================================

function normalizeURLForComparison(input) {
    try {
        const parsedURL = new URL(input);

        if (parsedURL.protocol !== "http:" && parsedURL.protocol !== "https:") {
            return null;
        }

        const pathname = parsedURL.pathname.replace(/\/+$/, "") || "/";
        const port = parsedURL.port ? ":" + parsedURL.port : "";
        return parsedURL.hostname + port + pathname + parsedURL.search;
    } catch (error) {
        return null;
    }
}


// =====================================
// 3. FUNGSI MEMERIKSA ALAMAT IP
// =====================================

function isIPv4(hostname) {
    const parts = hostname.split(".");

    if (parts.length !== 4) {
        return false;
    }

    return parts.every(function(part) {
        return /^\d+$/.test(part) &&
            Number(part) >= 0 &&
            Number(part) <= 255;
    });
}


// =====================================
// 4. URL ANALYZER
// =====================================

function analyzeURL(url) {
    const parsedURL = new URL(url);
    const hostname = parsedURL.hostname;

    const ipAddress = isIPv4(hostname);

    // R-02 checks the URL text because URL parsing separates user info.
    const containsAtSymbol = url.includes("@");

    // Memeriksa panjang URL
    const longURL = url.length > 100;

    // Menghitung perkiraan jumlah subdomain
    let subdomainCount = 0;

    if (!ipAddress) {
        const domainParts = hostname.split(".");
        subdomainCount = Math.max(0, domainParts.length - 2);
    }

    const unusualSubdomain = subdomainCount > 3;

    // Memeriksa protokol
    const usesHTTPS = parsedURL.protocol === "https:";

    return {
        hostname: hostname,
        ipAddress: ipAddress,
        containsAtSymbol: containsAtSymbol,
        longURL: longURL,
        subdomainCount: subdomainCount,
        unusualSubdomain: unusualSubdomain,
        usesHTTPS: usesHTTPS
    };
}


// =====================================
// 5. RULE-BASED DETECTION
// =====================================

function evaluateRules(url, analysis) {
    let score = 0;
    const reasons = [];
    const normalizedURL = normalizeURLForComparison(url);

    // URL uji diklasifikasikan terpisah dari referensi phishing aktual.
    const isPhishingTestURL = PHISHING_TEST_URLS.some(function(item) {
        return normalizeURLForComparison(item) === normalizedURL;
    });

    if (isPhishingTestURL) {
        return {
            category: "Terindikasi Phishing - URL Uji",
            score: 100,
            referenceStatus: "URL uji Google Safe Browsing; bukan bukti bahwa seluruh website pada domain tersebut berbahaya.",
            reasons: [
                "URL cocok dengan alamat pengujian phishing Google Safe Browsing.",
                "Ini adalah alamat pengujian, bukan bukti bahwa seluruh website pada domain tersebut berbahaya."
            ]
        };
    }

    const isMalwareTestURL = MALWARE_TEST_URLS.some(function(item) {
        return normalizeURLForComparison(item) === normalizedURL;
    });

    if (isMalwareTestURL) {
        return {
            category: "Terindikasi Malware - URL Uji",
            score: 100,
            referenceStatus: "URL uji malware Google Safe Browsing; bukan bukti bahwa seluruh website pada domain tersebut berbahaya.",
            reasons: [
                "URL cocok dengan alamat pengujian malware Google Safe Browsing.",
                "Ini adalah alamat pengujian, bukan bukti bahwa seluruh website pada domain tersebut berbahaya."
            ]
        };
    }

    // R-05: Pencocokan URL dengan referensi phishing aktual yang terverifikasi.
    const isKnownPhishing = KNOWN_PHISHING_URLS.some(function(item) {
        return normalizeURLForComparison(item) === normalizedURL;
    });

    // Jika cocok dengan referensi terverifikasi
    if (isKnownPhishing) {
        return {
            category: "Terindikasi Phishing",
            score: 100,
            referenceStatus: "Cocok dengan referensi phishing aktual yang terverifikasi.",
            reasons: [
                "URL cocok dengan daftar referensi phishing yang telah diverifikasi."
            ]
        };
    }

    // R-01: URL menggunakan alamat IP sebagai host
    if (analysis.ipAddress) {
        score += 2;
        reasons.push(
            "R-01: Website menggunakan alamat IP langsung sebagai host."
        );
    }

    // R-02: URL menggunakan simbol @ pada bagian informasi login
    if (analysis.containsAtSymbol) {
        score += 2;
        reasons.push(
            "R-02: URL mengandung informasi login atau simbol @ pada bagian alamat."
        );
    }

    // R-03: URL terlalu panjang atau memiliki terlalu banyak subdomain
    if (analysis.longURL) {
        score += 1;
        reasons.push(
            "R-03: Panjang URL lebih dari 100 karakter."
        );
    }

    // R-03: Jumlah subdomain tidak lazim
    if (analysis.unusualSubdomain) {
        score += 1;
        reasons.push(
            "R-03: URL memiliki lebih dari 3 subdomain."
        );
    }

    // R-06: Informasi protokol HTTPS
    if (!analysis.usesHTTPS) {
        score += 1;
        reasons.push(
            "R-06: URL menggunakan HTTP, bukan HTTPS. Ini hanya indikator tambahan."
        );
    } else {
        reasons.push(
            "R-06: URL menggunakan HTTPS. Namun, HTTPS tidak menjamin website tepercaya."
        );
    }

    // Menentukan kategori berdasarkan gabungan indikator
    let category;

    if (score >= 3) {
        category = "Mencurigakan";
    } else {
        category = "Tidak Ditemukan Indikasi Phishing";
    }

    if (reasons.length === 0) {
        reasons.push("Tidak ditemukan karakteristik yang diperiksa.");
    }

    return {
        category: category,
        score: score,
        referenceStatus: KNOWN_PHISHING_URLS.length === 0
            ? "Daftar referensi terverifikasi belum tersedia; kecocokan belum dapat dipastikan."
            : "Tidak cocok dengan daftar referensi phishing terverifikasi.",
        reasons: reasons
    };
}


// =====================================
// 6. SARAN TINDAKAN
// =====================================

function getRecommendation(category) {
    if (
        category === "Terindikasi Phishing" ||
        category === "Terindikasi Phishing - URL Uji" ||
        category === "Terindikasi Malware - URL Uji"
    ) {
        return "Hindari membuka tautan dan jangan memasukkan kata sandi atau informasi pribadi. Verifikasi melalui kanal resmi.";
    }

    if (category === "Mencurigakan") {
        return "Periksa kembali nama domain dan sumber tautan. Jangan memasukkan data pribadi sebelum memastikan keasliannya.";
    }

    return "Tidak ditemukan indikasi berdasarkan aturan yang tersedia. Tetap periksa alamat domain dan pastikan sumber website tepercaya.";
}


// =====================================
// 7. MENAMPILKAN HASIL
// =====================================

function displayResult(title, message, details) {
    resultCard.style.display = "block";

    resultMessage.textContent = title + " - " + message;

    resultDetails.replaceChildren();

    details.forEach(function(detail) {
        const paragraph = document.createElement("p");
        paragraph.textContent = detail;
        resultDetails.appendChild(paragraph);
    });

    document.getElementById("hasil").scrollIntoView({
        behavior: "smooth"
    });
}


// =====================================
// 8. RIWAYAT PEMERIKSAAN (DATABASE)
// =====================================

function getCategoryClass(category) {
    if (category.indexOf("Terindikasi") === 0) {
        return "danger";
    }
    if (category === "Mencurigakan") {
        return "warning";
    }
    return "safe";
}

function updateDbBadge(connected, label) {
    if (!dbStatusBadge) {
        return;
    }
    dbStatusBadge.textContent = label;
    dbStatusBadge.classList.remove("connected", "disconnected");
    dbStatusBadge.classList.add(connected ? "connected" : "disconnected");
}

function renderHistoryItems(items) {
    if (!historyList) {
        return;
    }

    historyList.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
        const emptyMsg = document.createElement("p");
        emptyMsg.className = "history-empty";
        emptyMsg.textContent = "Belum ada riwayat pemeriksaan tersimpan di database.";
        historyList.appendChild(emptyMsg);
        return;
    }

    items.forEach(function(item) {
        const row = document.createElement("div");
        row.className = "history-item";

        const info = document.createElement("div");

        const urlEl = document.createElement("div");
        urlEl.className = "history-url";
        urlEl.textContent = item.input_url;

        const metaEl = document.createElement("div");
        metaEl.className = "history-meta";
        metaEl.textContent =
            "Domain: " + (item.domain || "-") +
            " • Skor: " + item.score +
            " • Waktu: " + item.scanned_at;

        info.appendChild(urlEl);
        info.appendChild(metaEl);

        const badge = document.createElement("span");
        badge.className = "history-category " + getCategoryClass(item.category || "");
        badge.textContent = item.category;

        row.appendChild(info);
        row.appendChild(badge);
        historyList.appendChild(row);
    });
}

async function loadScanHistory() {
    if (!isHttpContext()) {
        updateDbBadge(false, "Mode Offline (buka via localhost)");
        if (historyList) {
            historyList.replaceChildren();
            const msg = document.createElement("p");
            msg.className = "history-empty";
            msg.textContent = "Buka halaman melalui XAMPP (http://localhost/PhishGuard-Agent/index.html/) untuk melihat riwayat dari database.";
            historyList.appendChild(msg);
        }
        return;
    }

    try {
        const response = await fetch(API_BASE_URL + "history.php?limit=8", {
            cache: "no-store"
        });
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Gagal terhubung ke database.");
        }

        updateDbBadge(true, "Terhubung ke " + (data.database || "phishguard_db") + " (" + data.totalScans + " data)");
        renderHistoryItems(data.items);
    } catch (error) {
        console.warn("Tidak dapat memuat riwayat database:", error);
        updateDbBadge(false, "Database belum terhubung");
        if (historyList) {
            historyList.replaceChildren();
            const msg = document.createElement("p");
            msg.className = "history-empty";
            msg.textContent = "Tidak dapat memuat riwayat dari database. Pastikan Apache & MySQL di XAMPP aktif.";
            historyList.appendChild(msg);
        }
    }
}


// =====================================
// 9. PROSES UTAMA PEMERIKSAAN URL
// =====================================

function buildScanResultDetails(params) {
    const details = [
        "Domain: " + params.hostname,
        "URL: " + params.url,
        "Skor indikator: " + params.score,
        "Waktu respons: " + params.responseTime + " ms",
        "Status referensi phishing: " + params.referenceStatus,
        "Status database: " + params.databaseStatus,
        "",
        "Alasan pemeriksaan:"
    ];

    params.reasons.forEach(function(reason) {
        details.push("- " + reason);
    });

    details.push("");
    details.push("Saran: " + params.recommendation);
    details.push("Catatan: Hasil ini merupakan pemeriksaan awal, bukan jaminan keamanan website.");
    return details;
}

function buildInvalidInputDetails(rawInput, message, responseTime) {
    return [
        "Domain: Tidak tersedia",
        "URL: " + (rawInput.trim() || "(kosong)"),
        "Skor indikator: Tidak dihitung",
        "Waktu respons: " + responseTime + " ms",
        "Status referensi phishing: Tidak diperiksa karena URL tidak valid.",
        "Alasan: " + message,
        "Saran: Masukkan URL dengan domain yang valid, misalnya https://example.com."
    ];
}

// Let the application show its own empty-input message in the result section.
scanForm.noValidate = true;

scanForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const startedAt = performance.now();
    const input = urlInput.value;
    const defaultButtonText = scanButton.textContent;

    scanButton.disabled = true;
    scanButton.textContent = "Memeriksa URL...";

    try {
        if (isHttpContext()) {
            try {
                const response = await fetch(API_BASE_URL + "scan.php", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({ url: input })
                });

                const data = await response.json();

                if (!response.ok || !data.success) {
                    throw new Error(data.error || "Terjadi kesalahan pada server.");
                }

                if (!data.valid) {
                    const responseTime = Number(data.responseTimeMs || (performance.now() - startedAt)).toFixed(2);
                    displayResult(
                        "Input Tidak Valid",
                        data.message,
                        buildInvalidInputDetails(input, data.message, responseTime)
                    );
                    return;
                }

                const details = buildScanResultDetails({
                    hostname: data.analysis.hostname,
                    url: data.url,
                    score: data.score,
                    responseTime: Number(data.responseTimeMs).toFixed(2),
                    referenceStatus: data.referenceStatus,
                    databaseStatus: data.savedToDatabase
                        ? "Tersimpan ke phishguard_db (ID #" + data.scanId + ")."
                        : "Tidak tersimpan ke database.",
                    reasons: data.reasons,
                    recommendation: data.recommendation
                });

                displayResult(data.category, "Pemeriksaan URL selesai.", details);
                await loadScanHistory();
                return;
            } catch (apiError) {
                console.warn("API PHP tidak tersedia, beralih ke analisis lokal:", apiError);
                updateDbBadge(false, "Mode Offline (gagal simpan ke DB)");
            }
        }

        const validation = validateURL(input);

        if (!validation.valid) {
            const responseTime = (performance.now() - startedAt).toFixed(2);
            displayResult(
                "Input Tidak Valid",
                validation.message,
                buildInvalidInputDetails(input, validation.message, responseTime)
            );
            return;
        }

        const analysis = analyzeURL(validation.url);
        const result = evaluateRules(validation.url, analysis);
        const responseTime = (performance.now() - startedAt).toFixed(2);

        const details = buildScanResultDetails({
            hostname: analysis.hostname,
            url: validation.url,
            score: result.score,
            responseTime: responseTime,
            referenceStatus: result.referenceStatus,
            databaseStatus: "Mode offline (hasil tidak tersimpan ke database).",
            reasons: result.reasons,
            recommendation: getRecommendation(result.category)
        });

        displayResult(result.category, "Pemeriksaan URL selesai.", details);

        console.log("Hasil Analisis:", analysis);
        console.log("Hasil Rule-Based Detection:", result);
    } catch (error) {
        const responseTime = (performance.now() - startedAt).toFixed(2);
        console.error("Kesalahan saat memeriksa URL:", error);

        displayResult(
            "Pemeriksaan Gagal",
            "Terjadi kesalahan saat memproses URL. Silakan coba lagi.",
            [
                "URL: " + (input.trim() || "(kosong)"),
                "Waktu respons: " + responseTime + " ms",
                "Status referensi phishing: Tidak dapat diperiksa.",
                "Saran: Periksa kembali alamat URL dan coba lagi."
            ]
        );
    } finally {
        scanButton.disabled = false;
        scanButton.textContent = defaultButtonText;
    }
});

document.addEventListener("DOMContentLoaded", function() {
    loadScanHistory();
});


// =====================================
// 10. INFORMASI SISTEM
// =====================================

console.log("=================================");
console.log("PHISHGUARD AGENT");
console.log("URL Analyzer aktif.");
console.log("Rule-Based Detection aktif.");
console.log("Sistem siap digunakan.");
console.log("=================================");
