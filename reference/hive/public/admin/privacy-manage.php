<?php
declare(strict_types=1);

require_once __DIR__.'/../../app/bootstrap.php';
require_admin();

require_once __DIR__.'/../../app/admin/navigation.php';

header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

$runtime = '/srv/valmis/runtime';

$pdo = new PDO(
    'sqlite:'.$runtime.'/grc-management/management.sqlite',
    null,
    null,
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
);

$pdo->exec('PRAGMA busy_timeout=5000');
$pdo->exec('PRAGMA foreign_keys=ON');

function gm_read(string $path): array {
    if (!is_readable($path)) return [];

    $size = filesize($path);

    if ($size === false || $size > 8388608) return [];

    $data = json_decode(file_get_contents($path), true);

    return is_array($data) ? $data : [];
}

function gm_rows(PDO $pdo, string $table): array {
    return $pdo->query(
        'SELECT * FROM '.$table
    )->fetchAll(PDO::FETCH_ASSOC);
}

function gm_date(string $value): bool {
    if ($value === '') return true;

    $date = DateTimeImmutable::createFromFormat(
        '!Y-m-d', $value
    );

    return $date !== false
        && $date->format('Y-m-d') === $value;
}

function gm_csv($value): string {
    $value = (string)$value;

    if (preg_match('/^[\s]*[=+\-@]/u', $value)
        || preg_match('/^[\t\r\n]/', $value)) {
        return "'".$value;
    }

    return $value;
}

$report = gm_read(
    $runtime.'/intelligence/privacy/grc-console.json'
);

$controls = [];

foreach ($report['controls'] ?? [] as $control) {
    $controls[$control['id']] = $control;
}

$modules = [
    'reviews' => [
        'label'=>'Validation des contrôles',
        'fields'=>[
            'status'=>['Statut', [
                'pending'=>'À examiner',
                'accepted'=>'Validation humaine',
                'rejected'=>'Non validé',
                'not_applicable'=>'Non applicable'
            ]],
            'evidence'=>['Référence du justificatif','textarea'],
            'notes'=>['Commentaire / justification','textarea'],
            'reviewer'=>['Validateur','text'],
            'review_due'=>['Prochain réexamen','date']
        ]
    ],
    'treatments'=>[
        'label'=>'Registre des traitements',
        'fields'=>[
            'title'=>['Intitulé','text'],
            'purpose'=>['Finalité','textarea'],
            'data_categories'=>['Catégories de données','textarea'],
            'legal_basis'=>['Base légale','text'],
            'retention'=>['Conservation','text'],
            'recipients'=>['Destinataires','textarea'],
            'safeguards'=>['Mesures de protection','textarea'],
            'status'=>['Statut',[
                'draft'=>'Brouillon',
                'reviewed'=>'Examiné',
                'archived'=>'Archivé'
            ]]
        ]
    ],
    'risks'=>[
        'label'=>'Registre des risques',
        'fields'=>[
            'title'=>['Risque','text'],
            'description'=>['Description','textarea'],
            'probability'=>['Probabilité','number'],
            'impact'=>['Impact','number'],
            'mitigation'=>['Mesures de réduction','textarea'],
            'owner'=>['Responsable','text'],
            'due_date'=>['Échéance','date'],
            'status'=>['Statut',[
                'unassessed'=>'Non évalué',
                'open'=>'Ouvert',
                'mitigating'=>'En traitement',
                'accepted'=>'Accepté',
                'closed'=>'Clôturé'
            ]]
        ]
    ],
    'actions'=>[
        'label'=>'Plan d’action',
        'fields'=>[
            'title'=>['Action','text'],
            'description'=>['Description','textarea'],
            'control_id'=>['Référence du contrôle','text'],
            'priority'=>['Priorité',[
                'low'=>'Faible',
                'medium'=>'Normale',
                'high'=>'Haute',
                'critical'=>'Critique'
            ]],
            'owner'=>['Responsable','text'],
            'due_date'=>['Échéance','date'],
            'status'=>['Statut',[
                'open'=>'À faire',
                'progress'=>'En cours',
                'done'=>'Terminé',
                'cancelled'=>'Annulé'
            ]]
        ]
    ]
];

$tab = $_GET['tab'] ?? 'overview';

if (!is_string($tab) ||
    !in_array($tab, array_merge(
        ['overview','audit','exports'],
        array_keys($modules)
    ), true)) {
    $tab = 'overview';
}

if (empty($_SESSION['gm_csrf'])) {
    $_SESSION['gm_csrf'] = bin2hex(random_bytes(32));
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!is_string($_POST['csrf'] ?? null) ||
        !hash_equals(
            $_SESSION['gm_csrf'],
            $_POST['csrf']
        )) {
        http_response_code(403);
        exit('Requête refusée.');
    }

    $entity = $_POST['entity'] ?? '';

    if (!is_string($entity) || !isset($modules[$entity])) {
        http_response_code(400);
        exit('Module invalide.');
    }

    try {
        $fields = $modules[$entity]['fields'];
        $values = [];

        foreach ($fields as $key => $field) {

            $value = $_POST[$key] ?? '';

            if (!is_string($value)) {
                throw new InvalidArgumentException(
                    'Valeur invalide.'
                );
            }

            $value = trim($value);

            if (mb_strlen($value) > 8000) {
                throw new InvalidArgumentException(
                    'Champ trop long.'
                );
            }

            $type = $field[1];

            if (is_array($type) &&
                !array_key_exists($value, $type)) {
                throw new InvalidArgumentException(
                    'Statut invalide.'
                );
            }

            if ($type === 'date' && !gm_date($value)) {
                throw new InvalidArgumentException(
                    'Date invalide.'
                );
            }

            if ($type === 'number' &&
                !in_array($value, ['1','2','3','4','5'], true)) {
                throw new InvalidArgumentException(
                    'Valeur attendue : 1 à 5.'
                );
            }

            $values[$key] = $value;
        }

        $id = $_POST['id'] ?? '';

        if (!is_string($id)) {
            throw new InvalidArgumentException(
                'Identifiant invalide.'
            );
        }

        if ($entity === 'reviews') {

            if (!isset($controls[$id])) {
                throw new InvalidArgumentException(
                    'Contrôle inconnu.'
                );
            }

            if ($values['status'] !== 'pending' &&
                ($values['notes'] === '' ||
                 $values['reviewer'] === '')) {
                throw new InvalidArgumentException(
                    'Validateur et justification obligatoires.'
                );
            }

            if ($values['status'] === 'accepted' &&
                ($values['evidence'] === '' ||
                 $values['review_due'] === '')) {
                throw new InvalidArgumentException(
                    'Justificatif et réexamen obligatoires.'
                );
            }

        } else {

            if ($values['title'] === '') {
                throw new InvalidArgumentException(
                    'Intitulé obligatoire.'
                );
            }

            if ($id !== '' && !ctype_digit($id)) {
                throw new InvalidArgumentException(
                    'Identifiant invalide.'
                );
            }
        }

        $pdo->beginTransaction();

        $keys = array_keys($values);

        if ($entity === 'reviews') {

            $sql = 'INSERT INTO reviews(control_id,'
                .implode(',', $keys)
                .') VALUES (?,'
                .implode(',', array_fill(0,count($keys),'?'))
                .') ON CONFLICT(control_id) DO UPDATE SET '
                .implode(',', array_map(
                    fn($k)=>$k.'=excluded.'.$k, $keys
                ))
                .',updated_at=CURRENT_TIMESTAMP';

            $pdo->prepare($sql)->execute(
                array_merge([$id], array_values($values))
            );

            $operation = 'review';

        } elseif ($id === '') {

            $sql = 'INSERT INTO '.$entity.'('
                .implode(',', $keys).') VALUES ('
                .implode(',',array_fill(0,count($keys),'?'))
                .')';

            $pdo->prepare($sql)->execute(
                array_values($values)
            );

            $id = $pdo->lastInsertId();
            $operation = 'create';

        } else {

            $check = $pdo->prepare(
                'SELECT id FROM '.$entity.' WHERE id=?'
            );

            $check->execute([$id]);

            if (!$check->fetchColumn()) {
                throw new InvalidArgumentException(
                    'Enregistrement introuvable.'
                );
            }

            $sql = 'UPDATE '.$entity.' SET '
                .implode(',',array_map(
                    fn($k)=>$k.'=?', $keys
                ))
                .',updated_at=CURRENT_TIMESTAMP WHERE id=?';

            $pdo->prepare($sql)->execute(
                array_merge(array_values($values),[$id])
            );

            $operation = 'update';
        }

        $pdo->prepare(
            'INSERT INTO audit_log
             (entity,entity_id,operation)
             VALUES (?,?,?)'
        )->execute([$entity,$id,$operation]);

        $pdo->commit();

        header(
            'Location: /admin/privacy-manage.php?tab='
            .rawurlencode($entity).'&saved=1',
            true,303
        );

        exit;

    } catch (Throwable $exception) {

        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        $error = $exception instanceof InvalidArgumentException
            ? $exception->getMessage()
            : 'Enregistrement impossible.';

        $tab = $entity;
    }
}

if (isset($_GET['export'])) {

    $format = $_GET['export'];

    if ($format === 'json') {

        $data = [
            'generated_at'=>gmdate('c'),
            'technical_report'=>$report
        ];

        foreach (array_keys($modules) as $entity) {
            $data[$entity] = gm_rows($pdo,$entity);
        }

        $data['audit_log'] = gm_rows($pdo,'audit_log');

        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="valmis-grc.json"');

        echo json_encode(
            $data,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE
        );

        exit;
    }

    if ($format === 'csv') {

        $entity = $_GET['entity'] ?? '';

        if (!is_string($entity) ||
            !isset($modules[$entity])) {
            http_response_code(400);
            exit('Export invalide.');
        }

        header('Content-Type: text/csv; charset=utf-8');

        header(
            'Content-Disposition: attachment; filename="grc-'
            .$entity.'.csv"'
        );

        $out = fopen('php://output','w');

        fwrite($out,"\xEF\xBB\xBF");

        $rows = gm_rows($pdo,$entity);

        if ($rows) {
            fputcsv($out,array_keys($rows[0]),';','"','');

            foreach ($rows as $row) {
                fputcsv(
                    $out,array_map('gm_csv',$row),
                    ';','"',''
                );
            }
        }

        fclose($out);
        exit;
    }

    http_response_code(400);
    exit('Format invalide.');
}

$reviews = gm_rows($pdo,'reviews');
$reviewMap = array_column($reviews,null,'control_id');

$accepted = 0;
$overdue = 0;
$today = date('Y-m-d');

foreach ($reviews as $review) {

    if (!isset($controls[$review['control_id']])) continue;

    $expired = $review['review_due'] !== ''
        && $review['review_due'] < $today;

    if ($expired) $overdue++;

    if ($review['status'] === 'accepted' && !$expired) {
        $accepted++;
    }
}

$navDefinitions = [
    'portfolio_profile'=>['name'=>'Contact & CV'],
    'educations'=>['name'=>'Formations'],
    'certifications'=>['name'=>'Certifications'],
    'experiences'=>['name'=>'Expériences'],
    'skills'=>['name'=>'Compétences'],
    'projects'=>['name'=>'CyberLab']
];

$tabs = ['overview'=>'Pilotage'];

foreach ($modules as $key=>$module) {
    $tabs[$key] = $module['label'];
}

$tabs['audit'] = 'Journal';
$tabs['exports'] = 'Exports';

?>
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport"
      content="width=device-width,initial-scale=1">
<title>GRC Management — VALMIS</title>
<link rel="stylesheet" href="/assets/style.css">
<link rel="stylesheet" href="/assets/valmis-console.css?layout=refined">
<link rel="stylesheet" href="/assets/valmis-privacy.css?layout=management">
<link rel="stylesheet" href="/assets/valmis-grc-management.css">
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
        <span class="pg-kicker">VALMIS / GRC ENGINE</span>
        <h1>Gestion de la conformité</h1>
        <p>Contrôles, risques, traitements et remédiation.</p>
    </div>

    <a class="pg-button" href="/admin/privacy.php">
        Rapports techniques
    </a>
</header>

<nav class="pg-tabs">

<?php foreach ($tabs as $key=>$label): ?>

    <a href="?tab=<?= e($key) ?>"
       class="<?= $tab===$key?'pg-active':'' ?>">
        <?= e($label) ?>
    </a>

<?php endforeach; ?>

</nav>

<?php if ($error !== ''): ?>
<div class="pg-warning"><?= e($error) ?></div>
<?php elseif (isset($_GET['saved'])): ?>
<div class="gm-success">Enregistrement effectué.</div>
<?php endif; ?>

<?php if ($tab === 'overview'): ?>

<div class="pg-kpis">

<?php foreach ([
    ['Contrôles techniques',count($controls)],
    ['Validations humaines',$accepted],
    ['Réexamens échus',$overdue],
    ['Actions ouvertes',(int)$pdo->query(
        "SELECT COUNT(*) FROM actions
         WHERE status IN ('open','progress')"
    )->fetchColumn()]
] as $metric): ?>

<div class="pg-card">
    <small><?= e($metric[0]) ?></small>
    <strong><?= (int)$metric[1] ?></strong>
</div>

<?php endforeach; ?>

</div>

<section class="pg-panel">
    <h2>Échéances et réexamens</h2>

    <?php foreach (['reviews','risks','actions'] as $entity): ?>

        <?php foreach (gm_rows($pdo,$entity) as $row): ?>

            <?php
            $due = $row['review_due']
                ?? $row['due_date'] ?? '';

            if ($due === '' || $due >= $today) continue;

            if (in_array($row['status'],[
                'done','closed','cancelled'
            ],true)) continue;
            ?>

            <div class="pg-row">
                <span><?= e(
                    $row['title'] ?? $row['control_id']
                ) ?></span>

                <span class="pg-amber">
                    Échu : <?= e($due) ?>
                </span>
            </div>

        <?php endforeach; ?>

    <?php endforeach; ?>

    <p class="pg-muted">
        Les validations humaines ne remplacent pas
        les résultats du collecteur technique.
    </p>
</section>

<section class="pg-panel">
    <h2>Services et expirations</h2>

    <?php $ai = $report['ai'] ?? []; ?>

    <div class="pg-row">
        <span>Politique IA — expiration déclarée</span>
        <strong><?= e(
            (string)($ai['expiration'] ?? 'Indisponible')
        ) ?></strong>
    </div>

    <div class="pg-row">
        <span>Autorisation LinkedIn OAuth</span>
        <a href="/admin/linkedin.php">
            Vérifier le compte
        </a>
    </div>
</section>

<?php elseif (isset($modules[$tab])): ?>

<?php
$module = $modules[$tab];

$rows = $tab === 'reviews'
    ? array_values($controls)
    : gm_rows($pdo,$tab);

if ($tab !== 'reviews') {
    array_unshift($rows,[]);
}
?>

<section class="pg-panel">

<h2><?= e($module['label']) ?></h2>

<?php foreach ($rows as $row): ?>

<?php
if ($tab === 'reviews') {
    $id = $row['id'];
    $title = $row['title'];
    $technical = $row['status'];
    $record = $reviewMap[$id] ?? [];
} else {
    $id = (string)($row['id'] ?? '');
    $title = $row['title'] ?? 'Nouvel enregistrement';
    $technical = '';
    $record = $row;
}
?>

<details class="gm-record">

<summary>
    <span><?= e($title) ?></span>

    <?php if ($tab === 'reviews'): ?>
        <small>
            <?= e($id) ?> ·
            Technique : <?= e($technical) ?> ·
            Humain : <?= e(
                $module['fields']['status'][1][
                    $record['status'] ?? 'pending'
                ] ?? 'À examiner'
            ) ?>
        </small>

    <?php elseif ($tab === 'risks' && $id !== ''): ?>

        <small>
        <?php if ($record['status']==='unassessed'): ?>
            Non évalué
        <?php else: ?>
            Criticité :
            <?= (int)$record['probability']
                * (int)$record['impact'] ?>/25
        <?php endif; ?>
        </small>

    <?php else: ?>
        <small><?= e($record['status'] ?? '') ?></small>
    <?php endif; ?>
</summary>

<?php if ($tab === 'reviews'): ?>
<p class="pg-muted"><?= e(
    (string)($row['evidence'] ?? '')
) ?></p>
<?php endif; ?>

<form method="post" class="gm-form">

<input type="hidden" name="csrf"
       value="<?= e($_SESSION['gm_csrf']) ?>">

<input type="hidden" name="entity"
       value="<?= e($tab) ?>">

<input type="hidden" name="id"
       value="<?= e($id) ?>">

<?php foreach ($module['fields'] as $key=>$field): ?>

<?php
$type = $field[1];
$value = (string)($record[$key] ?? '');

if ($value === '' && is_array($type)) {
    $value = (string)array_key_first($type);
}

if ($value === '' && $type === 'number') {
    $value = '1';
}

if ($tab === 'risks' && $key === 'status'
    && $id === '') {
    $value = 'unassessed';
}
?>

<label class="<?= $type==='textarea'?'gm-wide':'' ?>">

<span><?= e($field[0]) ?></span>

<?php if (is_array($type)): ?>

<select name="<?= e($key) ?>">

<?php foreach ($type as $option=>$label): ?>

<option value="<?= e($option) ?>"
    <?= $value===$option?'selected':'' ?>>
    <?= e($label) ?>
</option>

<?php endforeach; ?>

</select>

<?php elseif ($type === 'textarea'): ?>

<textarea name="<?= e($key) ?>"
          rows="3" maxlength="8000"><?= e($value) ?></textarea>

<?php else: ?>

<input type="<?= e($type) ?>"
       name="<?= e($key) ?>"
       value="<?= e($value) ?>"
       <?= $type==='number'?'min="1" max="5" required':'' ?>
       <?= $key==='title'?'required':'' ?>>

<?php endif; ?>

</label>

<?php endforeach; ?>

<div class="gm-wide">
    <button class="pg-button" type="submit">
        Enregistrer
    </button>
</div>

</form>

</details>

<?php endforeach; ?>

</section>

<?php elseif ($tab === 'audit'): ?>

<section class="pg-panel">
<h2>Journal des modifications</h2>

<?php foreach ($pdo->query(
    'SELECT * FROM audit_log ORDER BY id DESC LIMIT 200'
)->fetchAll(PDO::FETCH_ASSOC) as $entry): ?>

<div class="pg-row">
    <span><?= e(
        $entry['entity'].' / '.$entry['entity_id']
    ) ?></span>

    <span><?= e($entry['operation']) ?></span>

    <small><?= e($entry['created_at']) ?> UTC</small>
</div>

<?php endforeach; ?>

</section>

<?php elseif ($tab === 'exports'): ?>

<section class="pg-panel">
<h2>Exports privés</h2>

<p class="pg-muted">
    Ces exports peuvent contenir des informations
    confidentielles. Ne pas les publier sans vérification.
</p>

<a class="pg-button" href="?export=json">
    Rapport complet JSON
</a>

<?php foreach ($modules as $key=>$module): ?>

<div class="pg-row">
    <span><?= e($module['label']) ?></span>

    <a class="pg-button"
       href="?export=csv&amp;entity=<?= e($key) ?>">
        CSV
    </a>
</div>

<?php endforeach; ?>

</section>

<?php endif; ?>

<footer class="pg-footer">
    VALMIS GRC Engine — Administration privée
</footer>

</main>
</div>
</body>
</html>
