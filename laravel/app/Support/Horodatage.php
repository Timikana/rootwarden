<?php

namespace App\Support;

/**
 * Les dates STOCKEES et les dates AFFICHEES ne sont pas dans le meme fuseau.
 *
 * STOCKAGE : UTC. `config('app.timezone')` reste `UTC` (le backend Python tourne
 * en UTC, son planificateur calcule `next_run` en UTC, et les colonnes sont
 * relues telles quelles). Rien ici ne change ce qui est ecrit.
 *
 * AFFICHAGE : `config('rootwarden.fuseau_affichage')`, variable d'environnement
 * `DISPLAY_TIMEZONE`, defaut `Europe/Paris`. Avant cette classe, les heures
 * stockees s'affichaient telles quelles — en UTC, sans le dire : une ligne du
 * journal ecrite a 10 h a Paris s'affichait « 08:00 ».
 *
 * Toute heure montree a une personne passe par `affiche()` ; toute borne saisie
 * par une personne (un jour de filtre) passe par `versStockage()` avant d'aller
 * en base. Les deux sens au meme endroit : ils ne peuvent pas diverger.
 */
final class Horodatage
{
    public const DEFAUT = 'Europe/Paris';

    private const FORMAT_STOCKAGE = 'Y-m-d H:i:s';

    /** Le fuseau d'affichage ; un nom inconnu retombe sur le defaut. */
    public static function fuseau(): \DateTimeZone
    {
        $nom = (string) config('rootwarden.fuseau_affichage', self::DEFAUT);
        try {
            return new \DateTimeZone($nom !== '' ? $nom : self::DEFAUT);
        } catch (\Throwable) {
            return new \DateTimeZone(self::DEFAUT);
        }
    }

    /** Le nom a ANNONCER a l'ecran (« Europe/Paris »). */
    public static function nomFuseau(): string
    {
        return self::fuseau()->getName();
    }

    /** Le fuseau du stockage : celui de l'application, UTC. */
    public static function fuseauStockage(): \DateTimeZone
    {
        return new \DateTimeZone((string) config('app.timezone', 'UTC') ?: 'UTC');
    }

    /**
     * Une date STOCKEE (fuseau de stockage), rendue dans le fuseau d'affichage.
     * `null` ou vide rend `''` ; une valeur illisible est rendue telle quelle
     * plutot que masquee.
     */
    public static function affiche(?string $stockee, string $format = self::FORMAT_STOCKAGE): string
    {
        if ($stockee === null || trim($stockee) === '') {
            return '';
        }
        try {
            return (new \DateTimeImmutable($stockee, self::fuseauStockage()))
                ->setTimezone(self::fuseau())->format($format);
        } catch (\Throwable) {
            return $stockee;
        }
    }

    /** Maintenant, dans le fuseau d'affichage. */
    public static function maintenant(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', self::fuseau());
    }

    /**
     * Une date SAISIE dans le fuseau d'affichage (ex. « 2026-03-01 00:00:00 »),
     * convertie au format et au fuseau du stockage, pour une comparaison en base.
     */
    public static function versStockage(string $affichee): string
    {
        return (new \DateTimeImmutable($affichee, self::fuseau()))
            ->setTimezone(self::fuseauStockage())->format(self::FORMAT_STOCKAGE);
    }

    /** Un instant (`DateTimeInterface`) rendu dans le fuseau d'affichage. */
    public static function instant(\DateTimeInterface $instant, string $format = self::FORMAT_STOCKAGE): string
    {
        return \DateTimeImmutable::createFromInterface($instant)->setTimezone(self::fuseau())->format($format);
    }
}
