-- ============================================================
-- Migration 083 - debian_securite : les correctifs publies par Debian
-- ============================================================
-- Debian corrige une faille sans changer la version amont du paquet. Le scan
-- CVE, qui compare cette version amont, signalait donc des failles deja
-- corrigees. Cette table garde une forme reduite des donnees publiques du
-- suivi de securite de Debian, partagee par les workers du backend. Une ligne
-- par paquet source, en JSON compresse. La ligne au nom vide porte la date de
-- chargement et la liste des CVE connues.
-- Contenu reconstructible : la vider ne perd rien.
-- Idempotente : IF NOT EXISTS.

CREATE TABLE IF NOT EXISTS debian_securite (
    source  VARCHAR(191) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    donnees MEDIUMBLOB NOT NULL,
    PRIMARY KEY (source)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
