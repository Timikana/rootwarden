<?php

namespace App\Support;

/**
 * `SECRET_KEY` absente ou mal formee : le chiffrement est refuse plutot que
 * fait sous une cle previsible (audit n°2, L5-03 / L4-02).
 */
class CleSecreteInvalide extends \RuntimeException
{
}
