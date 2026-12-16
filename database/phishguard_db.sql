CREATE DATABASE IF NOT EXISTS `phishguard_db`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `phishguard_db`;


CREATE TABLE IF NOT EXISTS `phishing_references` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `url` TEXT NOT NULL,
  `normalized_url` VARCHAR(500) NOT NULL,
  `domain` VARCHAR(255) NOT NULL,
  `source` VARCHAR(100) DEFAULT 'manual',
  `status` ENUM('verified', 'inactive') NOT NULL DEFAULT 'verified',
  `notes` TEXT DEFAULT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_phishing_normalized_url` (`normalized_url`),
  KEY `idx_phishing_domain` (`domain`),
  KEY `idx_phishing_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `scan_history` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `input_url` TEXT NOT NULL,
  `normalized_url` VARCHAR(500) DEFAULT NULL,
  `domain` VARCHAR(255) DEFAULT NULL,
  `is_ip_address` TINYINT(1) NOT NULL DEFAULT 0,
  `contains_at_symbol` TINYINT(1) NOT NULL DEFAULT 0,
  `is_long_url` TINYINT(1) NOT NULL DEFAULT 0,
  `subdomain_count` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  `unusual_subdomain` TINYINT(1) NOT NULL DEFAULT 0,
  `uses_https` TINYINT(1) NOT NULL DEFAULT 0,
  `score` INT NOT NULL DEFAULT 0,
  `category` VARCHAR(100) NOT NULL,
  `reference_status` TEXT DEFAULT NULL,
  `reasons` TEXT DEFAULT NULL,
  `response_time_ms` DECIMAL(10,2) DEFAULT NULL,
  `scanned_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_scan_domain` (`domain`),
  KEY `idx_scan_category` (`category`),
  KEY `idx_scan_scanned_at` (`scanned_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `detection_rules` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `rule_code` VARCHAR(20) NOT NULL,
  `rule_name` VARCHAR(150) NOT NULL,
  `description` TEXT NOT NULL,
  `score_weight` INT NOT NULL DEFAULT 0,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_rule_code` (`rule_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `detection_rules` (`rule_code`, `rule_name`, `description`, `score_weight`, `is_active`)
VALUES
  ('R-01', 'Alamat IP sebagai Host', 'Website menggunakan alamat IP langsung sebagai host.', 2, 1),
  ('R-02', 'Simbol @ pada URL', 'URL mengandung informasi login atau simbol @ pada bagian alamat.', 2, 1),
  ('R-03-LEN', 'URL Terlalu Panjang', 'Panjang URL lebih dari 100 karakter.', 1, 1),
  ('R-03-SUB', 'Subdomain Tidak Lazim', 'URL memiliki lebih dari 3 subdomain.', 1, 1),
  ('R-05', 'Referensi Phishing Terverifikasi', 'URL cocok dengan daftar referensi phishing aktual yang terverifikasi.', 100, 1),
  ('R-06', 'Protokol Non-HTTPS', 'URL menggunakan HTTP, bukan HTTPS (indikator tambahan).', 1, 1)
ON DUPLICATE KEY UPDATE
  `rule_name` = VALUES(`rule_name`),
  `description` = VALUES(`description`),
  `score_weight` = VALUES(`score_weight`),
  `is_active` = VALUES(`is_active`);
