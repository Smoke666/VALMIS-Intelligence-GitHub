<?php
declare(strict_types=1);

require_once __DIR__.'/../../app/bootstrap.php';
require_admin();

require_once __DIR__.'/../../app/admin/navigation.php';

header('Cache-Control: no-store, private');

$base = '/srv/valmis/runtime/'
      .'intelligence/privacy/';

function pg_read(string $path): array {
    if (!is_readable($path)) return [];

    $size = filesize($path);

    if ($size === false || $size > 8388608) return [];

    $data = json_decode(
        file_get_contents($path), true
    );

    return is_array($data) ? $data : [];
}

function pg_date($value): string {
    if (!$value) return 'Indisponible';

    try {
        $date = new DateTimeImmutable((string)$value);

        return $date->setTimezone(
            new DateTimeZone('Europe/Paris')
        )->format('d/m/Y à H:i');
    } catch (Throwable $e) {
        return 'Indisponible';
    }
}

function pg_label($status): string {
    return [
        'verified' => 'Preuve confirmée',
        'review' => 'À vérifier',
        'manual' => 'Validation humaine'
    ][$status] ?? 'Indéterminé';
}

function pg_value($value): string {
    if ($value === null) return 'Non renseigné';
    if ($value === true) return 'Oui';
    if ($value === false) return 'Non';
    if (is_scalar($value)) return (string)$value;

    return 'Non renseigné';
}

$report = pg_read($base.'grc-console.json');
$history = pg_read($base.'grc-history.json');
$legacy = pg_read($base.'status.json');

$controls = $report['controls'] ?? [];
$retention = $report['retention'] ?? [];
$ai = $report['ai'] ?? [];

$groups = [];

foreach ($controls as $control) {
    $groups[$control['domain']][] = $control;
}

$total = count($controls);

$verified = count(array_filter(
    $controls,
    fn($c) => $c['status'] === 'verified'
));

$manual = count(array_filter(
    $controls,
    fn($c) => $c['status'] === 'manual'
));

$review = count(array_filter(
    $controls,
    fn($c) => $c['status'] === 'review'
));

$coverage = $total
    ? round($verified * 100 / $total, 1)
    : 0;

$timestamp = strtotime(
    $report['generated_at'] ?? ''
);

$fresh = $timestamp !== false
    && time() >= $timestamp
    && time() - $timestamp <= 129600;

$purge = !$fresh || empty($retention['fresh'])
    ? 'À vérifier'
    : match ($retention['consolidated_automatic'] ?? null) {
        true => 'Ciblée — déclarée',
        false => 'Inactive — déclarée',
        default => 'Indéterminée'
    };

$tabs = [
    'overview' => 'Vue d’ensemble',
    'controls' => 'Contrôles',
    'register' => 'Registre',
    'retention' => 'Conservation',
    'governance' => 'IA & OAuth',
    'audits' => 'Audits'
];

$tab = $_GET['tab'] ?? 'overview';

if (!is_string($tab) || !isset($tabs[$tab])) {
    $tab = 'overview';
}

$register = $legacy['register'] ?? [];

$additional = [
    [
        'purpose' => 'Sécurité des connexions',
        'data_categories' => 'Tentatives et événements de connexion',
        'retention' => '30 jours selon rapport existant',
        'legal_basis' => 'Intérêt légitime à évaluer',
        'review_status' => 'draft'
    ],
    [
        'purpose' => 'Gestion des candidatures',
        'data_categories' => 'Offres, candidatures, entretiens',
        'retention' => 'À définir',
        'legal_basis' => 'Applicabilité et base à déterminer',
        'review_status' => 'draft'
    ],
    [
        'purpose' => 'Contacts professionnels',
        'data_categories' => 'Coordonnées et échanges professionnels',
        'retention' => 'À définir',
        'legal_basis' => 'Applicabilité et base à déterminer',
        'review_status' => 'draft'
    ],
    [
        'purpose' => 'Documents professionnels',
        'data_categories' => 'CV et documents de candidature',
        'retention' => 'À définir',
        'legal_basis' => 'Applicabilité et base à déterminer',
        'review_status' => 'draft'
    ],
    [
        'purpose' => 'Connexion LinkedIn OAuth',
        'data_categories' => 'Identifiant, profil et autorisation OAuth',
        'retention' => 'Cycle de vie à documenter',
        'legal_basis' => 'À déterminer',
        'review_status' => 'draft'
    ],
    [
        'purpose' => 'Publications LinkedIn',
        'data_categories' => 'Contenus, identifiants de publication',
        'retention' => 'À définir',
        'legal_basis' => 'À déterminer',
        'review_status' => 'draft'
    ]
];

$register = array_merge($register, $additional);

/*
 * Définitions minimales pour le menu commun.
 * Les clés doivent correspondre aux modules du portfolio.
 */
$navDefinitions = [
    'portfolio_profile' => ['name'=>'Contact & CV'],
    'educations' => ['name'=>'Formations'],
    'certifications' => ['name'=>'Certifications'],
    'experiences' => ['name'=>'Expériences'],
    'skills' => ['name'=>'Compétences'],
    'projects' => ['name'=>'CyberLab']
];

$scopeLabels = [
    'http_telemetry_ordinary' => 'Télémétrie HTTP',
    'login_guard' => 'Login Guard',
    'http_historical' => 'Historique HTTP',
    'geoip' => 'GeoIP',
    'security_events' => 'Événements de sécurité',
    'confirmed_incidents' => 'Incidents confirmés',
    'unknown_events' => 'Événements non qualifiés'
];

?>
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>Privacy &amp; Compliance — VALMIS</title>
<link rel="stylesheet" href="/assets/style.css">
<link rel="stylesheet" href="/assets/valmis-console.css?layout=refined">
<link rel="stylesheet" href="/assets/valmis-privacy.css?layout=console">
<script src="/assets/valmis-console.js?layout=refined" defer></script>
</head>

<body class="vg-admin vc-console pg-body">
<div class="admin-shell">

<?php vc_navigation(
    $navDefinitions,
    '/admin/privacy.php'
); ?>

<main class="admin-main pg-main">

<header class="pg-header">
    <div>
        <span class="pg-kicker">
            VALMIS / SYSTÈME / GOUVERNANCE
        </span>
        <h1>Privacy &amp; Compliance</h1>
        <p>Governance, Risk &amp; Compliance</p>
    </div>

    <a class="pg-button" href="/admin/privacy-manage.php">Gérer la conformité</a>
</header>

<nav class="pg-tabs" aria-label="Privacy & Compliance">

<?php foreach ($tabs as $key => $label): ?>
    <a href="?tab=<?= e($key) ?>"
       class="<?= $tab === $key ? 'pg-active' : '' ?>"
       <?= $tab === $key ? 'aria-current="page"' : '' ?>>
        <?= e($label) ?>
    </a>
<?php endforeach; ?>

</nav>

<?php if (!$fresh): ?>
<div class="pg-warning">
    Rapport absent ou ancien.
    Les résultats affichés doivent être actualisés.
</div>
<?php endif; ?>

<?php if ($tab === 'overview'): ?>

<div class="pg-kpis">

<?php foreach ([
    ['Contrôles documentés', $total, 'blue'],
    ['Preuves confirmées', $verified, 'green'],
    ['À examiner', $manual + $review, 'amber'],
    ['Purge automatique', $purge, 'blue']
] as $metric): ?>

    <article class="pg-card">
        <small><?= e($metric[0]) ?></small>
        <strong class="pg-<?= e($metric[2]) ?>">
            <?= e((string)$metric[1]) ?>
        </strong>
    </article>

<?php endforeach; ?>

</div>

<section class="pg-panel">
    <h2>Couverture des preuves</h2>

    <div class="pg-coverage">
        <strong><?= e((string)$coverage) ?> %</strong>
        <span><?= $verified ?> / <?= $total ?> contrôles</span>
    </div>

    <progress max="<?= max(1, $total) ?>"
              value="<?= $verified ?>"></progress>

    <p class="pg-muted">
        Couverture des preuves au dernier audit,
        et non score de conformité RGPD.
    </p>

    <p class="pg-muted">
        Dernier audit :
        <?= e(pg_date($report['generated_at'] ?? null)) ?>
    </p>
</section>

<section class="pg-panel">
    <h2>Domaines de gouvernance</h2>

    <div class="pg-domains">

    <?php foreach ($groups as $domain => $items): ?>

        <?php $passed = count(array_filter(
            $items,
            fn($c) => $c['status'] === 'verified'
        )); ?>

        <a class="pg-domain"
           href="?tab=controls#<?= e(
               $items[0]['id']
           ) ?>">
            <strong><?= e($domain) ?></strong>
            <span><?= $passed ?> / <?= count($items) ?></span>
            <progress max="<?= count($items) ?>"
                      value="<?= $passed ?>"></progress>
        </a>

    <?php endforeach; ?>

    </div>
</section>

<section class="pg-panel">
    <h2>Actions à examiner</h2>

    <?php foreach (array_slice(array_values(
        array_filter(
            $controls,
            fn($c) => $c['status'] !== 'verified'
        )
    ), 0, 6) as $control): ?>

        <a class="pg-row"
           href="?tab=controls#<?= e($control['id']) ?>">
            <span><?= e($control['title']) ?></span>
            <span class="pg-amber">
                <?= e(pg_label($control['status'])) ?>
            </span>
        </a>

    <?php endforeach; ?>

</section>

<?php elseif ($tab === 'controls'): ?>

<?php foreach ($groups as $domain => $items): ?>

<section class="pg-panel">
    <h2><?= e($domain) ?></h2>

    <?php foreach ($items as $control): ?>

    <div class="pg-row" id="<?= e($control['id']) ?>">
        <div>
            <small><?= e($control['id']) ?></small>
            <strong><?= e($control['title']) ?></strong>
            <p><?= e($control['evidence']) ?></p>
        </div>

        <span class="<?= $control['status'] === 'verified'
            ? 'pg-green' : 'pg-amber' ?>">
            <?= e(pg_label($control['status'])) ?>
        </span>
    </div>

    <?php endforeach; ?>

</section>

<?php endforeach; ?>

<?php elseif ($tab === 'register'): ?>

<section class="pg-panel">
    <h2>Registre des traitements</h2>

    <p class="pg-muted">
        <?= count($register) ?> traitements recensés.
        Inventaire documentaire à valider.
    </p>

    <div class="pg-table-wrap">
    <table class="pg-table">
        <thead>
            <tr>
                <th>Finalité</th>
                <th>Données</th>
                <th>Base légale</th>
                <th>Conservation</th>
                <th>Statut</th>
            </tr>
        </thead>
        <tbody>

        <?php foreach ($register as $row): ?>

        <tr>
            <?php foreach ([
                'purpose',
                'data_categories',
                'legal_basis',
                'retention'
            ] as $key): ?>
                <td><?= e(pg_value(
                    $row[$key] ?? null
                )) ?></td>
            <?php endforeach; ?>

            <td class="pg-amber">
                <?= e(match ($row['review_status'] ?? '') {
                    'draft' => 'Brouillon',
                    'planned' => 'Prévu',
                    default => 'À examiner'
                }) ?>
            </td>
        </tr>

        <?php endforeach; ?>

        </tbody>
    </table>
    </div>

    <p class="pg-muted">
        Les bases légales proposées ne constituent
        pas une validation juridique.
    </p>
</section>

<?php elseif ($tab === 'retention'): ?>

<section class="pg-panel">
    <h2>Politique de conservation</h2>

    <p class="pg-muted">
        Rapport source :
        <?= e(pg_date($retention['generated_at'] ?? null)) ?>
    </p>

    <?php foreach ($retention['scope'] ?? [] as $key => $item): ?>

    <div class="pg-row">
        <div>
            <strong><?= e($scopeLabels[$key] ?? $key) ?></strong>
            <p><?= isset($item['days'])
                ? (int)$item['days'].' jours'
                : 'Durée à qualifier' ?></p>
        </div>

        <span><?= e(match ($item['automatic'] ?? null) {
            true => 'Automatique déclaré',
            false => 'Non automatique',
            default => 'Indéterminé'
        }) ?></span>
    </div>

    <?php endforeach; ?>

</section>

<section class="pg-panel">
    <h2>Dernières exécutions</h2>

    <?php foreach ([
        'http'=>'Télémétrie HTTP',
        'login'=>'Login Guard'
    ] as $key => $label): ?>

    <?php $execution = $retention[$key] ?? []; ?>

    <div class="pg-row">
        <div>
            <strong><?= e($label) ?></strong>
            <p><?= e(pg_date(
                $execution['generated_at'] ?? null
            )) ?></p>
        </div>

        <span>
            Suppressions :
            <?= e(pg_value(
                $execution['rows_deleted'] ?? null
            )) ?>
        </span>
    </div>

    <?php endforeach; ?>

</section>

<div class="pg-warning">
    Interface consultative.
    Aucune purge ne peut être déclenchée depuis cette page.
</div>

<?php elseif ($tab === 'governance'): ?>

<section class="pg-panel">
    <h2>Politique de sécurité IA</h2>

    <?php foreach ([
        'Expiration' => pg_date($ai['expiration'] ?? null),
        'Dernière vérification' => pg_date(
            $ai['generated_at'] ?? null
        ),
        'Validité déclarée (jours)' =>
            $ai['validity_days'] ?? null,
        'Renouvellement anticipé (jours)' =>
            $ai['renew_before_days'] ?? null
    ] as $label => $value): ?>

        <div class="pg-row">
            <span><?= e($label) ?></span>
            <strong><?= e(pg_value($value)) ?></strong>
        </div>

    <?php endforeach; ?>

</section>

<section class="pg-panel">
    <h2>Services tiers et OAuth</h2>

    <?php foreach (
        $groups['Services tiers et OAuth'] ?? []
        as $control
    ): ?>

        <div class="pg-row">
            <div>
                <strong><?= e($control['title']) ?></strong>
                <p><?= e($control['evidence']) ?></p>
            </div>

            <span><?= e(pg_label($control['status'])) ?></span>
        </div>

    <?php endforeach; ?>

    <a class="pg-button" href="/admin/linkedin.php">
        Consulter LinkedIn Connect
    </a>

</section>

<?php elseif ($tab === 'audits'): ?>

<section class="pg-panel">
    <h2>Historique des audits</h2>

    <div class="pg-table-wrap">
    <table class="pg-table">
        <thead>
            <tr>
                <th>Date</th>
                <th>Contrôles</th>
                <th>Preuves</th>
                <th>À vérifier</th>
                <th>Validation humaine</th>
            </tr>
        </thead>
        <tbody>

        <?php foreach (array_reverse($history) as $entry): ?>

        <tr>
            <td><?= e(pg_date(
                $entry['generated_at'] ?? null
            )) ?></td>
            <td><?= (int)($entry['total'] ?? 0) ?></td>
            <td class="pg-green">
                <?= (int)($entry['verified'] ?? 0) ?>
            </td>
            <td><?= (int)($entry['review'] ?? 0) ?></td>
            <td class="pg-amber">
                <?= (int)($entry['manual'] ?? 0) ?>
            </td>
        </tr>

        <?php endforeach; ?>

        </tbody>
    </table>
    </div>

</section>

<section class="pg-panel">
    <h2>Actualisation des preuves</h2>

    <p>Exécution locale depuis Hive.</p>

    <pre class="pg-command">sudo python3 /srv/valmis/private/maintenance/privacy-grc/consolidate.py</pre>

    <p class="pg-muted">
        Cette commande actualise les rapports GRC.
        Elle ne déclenche aucune purge.
    </p>

</section>

<?php endif; ?>

<footer class="pg-footer">
    VALMIS Management Console — Privacy &amp; Compliance
</footer>

</main>
</div>
</body>
</html>
