-- ============================================================
-- Migration 068 - etat de lecture et de masquage PAR COMPTE des diffusions
-- ============================================================
-- Une notification de diffusion (notifications.user_id = 0) est UNE ligne
-- partagee par tous les administrateurs. Marquer lue ou supprimer agissait sur
-- cette ligne : un administrateur effacait l alerte pour tous, superadmins
-- compris.
--
-- Cette table porte l etat de CHAQUE compte pour chaque diffusion :
--   read_at    lue par ce compte
--   hidden_at  retiree de SA liste par ce compte (la diffusion reste aux autres)
--
-- Une notification INDIVIDUELLE (user_id > 0) garde son comportement :
-- notifications.read_at, et la suppression retire la ligne.
-- notifications.read_at deja pose sur une diffusion AVANT cette migration reste
-- lu comme lu pour tous : rien ne reapparait au deploiement.
-- Idempotente : IF NOT EXISTS.

CREATE TABLE IF NOT EXISTS notification_user_state (
    notification_id INT       NOT NULL,
    user_id         INT       NOT NULL,
    read_at         TIMESTAMP NULL DEFAULT NULL,
    hidden_at       TIMESTAMP NULL DEFAULT NULL,
    PRIMARY KEY (notification_id, user_id),
    INDEX idx_nus_user (user_id),
    FOREIGN KEY (notification_id) REFERENCES notifications(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
