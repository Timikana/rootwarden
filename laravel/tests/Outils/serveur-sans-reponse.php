<?php

/*
 * Un backend qui RECOIT la requete et n'y repond pas : `muet` garde la connexion
 * ouverte, `coupe` la ferme. Imprime « pret <port> », puis « recu <chemin> » a
 * chaque requete lue : c'est la preuve qu'elle est partie.
 */
$mode = $argv[1] ?? 'muet';
$serveur = stream_socket_server('tcp://127.0.0.1:0', $errno, $erreur);
if ($serveur === false) {
    fwrite(STDERR, $erreur);
    exit(1);
}
echo 'pret ', substr(strrchr(stream_socket_get_name($serveur, false), ':'), 1), "\n";
$ouvertes = [];
while ($c = @stream_socket_accept($serveur, 60)) {
    $ligne = (string) fgets($c);
    while (($l = fgets($c)) !== false && trim($l) !== '') {
        // en-tetes lus jusqu'au bout
    }
    echo 'recu ', explode(' ', $ligne)[1] ?? '?', "\n";
    if ($mode === 'coupe') {
        fclose($c);
    } else {
        $ouvertes[] = $c;
    }
}
