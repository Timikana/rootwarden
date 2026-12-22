<?php

namespace App\Http\Middleware;

use App\Services\JournalAudit;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Exige un role au moins egal a celui demande.
 *
 * `role:2` = administrateur ou au-dessus. Les identifiants numeriques sont
 * ceux du legacy : 1 lecteur, 2 administrateur, 3 superadministrateur.
 *
 * Le role vient de la session, mais il y a ete pose apres verification EN BASE
 * au moment du second facteur, et la session est regeneree a cet instant.
 */
class ExigeRole
{
    public function handle(Request $requete, Closure $suite, string $minimum): Response
    {
        $role = (int) $requete->session()->get('role_id', 0);
        if ($role < (int) $minimum) {
            $this->journaliseLeRefus((int) $requete->session()->get('utilisateur_id', 0), $role, $minimum, $requete);
            abort(403, __('acces.role_insuffisant'));
        }

        return $suite($requete);
    }

    /**
     * Audit n°2, L4-11 : un refus de ROLE ne laissait aucune trace, alors qu'un
     * refus de PERMISSION en laisse une (`ExigePermission`). Meme forme : le
     * refus a deja eu lieu, la trace ne decide rien, et son echec n'ouvre rien.
     */
    private function journaliseLeRefus(int $idCompte, int $role, string $minimum, Request $requete): void
    {
        if ($idCompte <= 0) {
            return;
        }
        try {
            app(JournalAudit::class)->ajoute($idCompte,
                "Role refuse : {$role} < {$minimum} sur " . $requete->method() . ' /' . ltrim($requete->path(), '/'));
        } catch (\Throwable $e) {
            Log::warning('refus de role non journalise', ['erreur' => $e->getMessage()]);
        }
    }
}
