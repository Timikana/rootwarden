<?php

namespace Tests\Support;

use DOMDocument;
use DOMElement;
use DOMXPath;
use Illuminate\Testing\TestResponse;

/**
 * La page RENDUE, interrogee comme l'utilisateur la voit : un element compte
 * comme visible si aucun de ses ancetres ne porte `hidden`.
 */
final class PageLue
{
    private DOMXPath $xpath;

    public function __construct(TestResponse $reponse)
    {
        $document = new DOMDocument();
        @$document->loadHTML('<?xml encoding="utf-8"?>' . $reponse->getContent());
        $this->xpath = new DOMXPath($document);
    }

    /** @return list<DOMElement> */
    public function tous(string $rw, ?DOMElement $dans = null): array
    {
        return iterator_to_array($this->xpath->query('.//*[@data-rw="' . $rw . '"]', $dans), false);
    }

    /** @return list<DOMElement> */
    public function visibles(string $rw, ?DOMElement $dans = null): array
    {
        return array_values(array_filter($this->tous($rw, $dans), fn (DOMElement $e) => $this->estVisible($e)));
    }

    public function estVisible(DOMElement $element): bool
    {
        for ($n = $element; $n instanceof DOMElement; $n = $n->parentNode) {
            if ($n->hasAttribute('hidden')) {
                return false;
            }
        }

        return true;
    }

    public function parId(string $id): ?DOMElement
    {
        $e = $this->xpath->query('//*[@id="' . $id . '"]')->item(0);

        return $e instanceof DOMElement ? $e : null;
    }

    /**
     * Ce qu'enverrait la soumission du formulaire sans rien y toucher.
     *
     * @return array<string, string>
     */
    public function champs(DOMElement $formulaire): array
    {
        $champs = [];
        foreach ($this->xpath->query('.//input[@name] | .//textarea[@name] | .//select[@name]', $formulaire) as $e) {
            $nom = $e->getAttribute('name');
            if ($nom === '_token') {
                continue;
            }
            if ($e->nodeName === 'select') {
                $choisie = $this->xpath->query('.//option[@selected]', $e)->item(0)
                    ?? $this->xpath->query('.//option', $e)->item(0);
                $champs[$nom] = $choisie instanceof DOMElement ? $choisie->getAttribute('value') : '';
            } else {
                $champs[$nom] = $e->nodeName === 'textarea' ? trim($e->textContent) : $e->getAttribute('value');
            }
        }

        return $champs;
    }
}
