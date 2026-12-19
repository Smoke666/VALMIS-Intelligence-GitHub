<?php

function vc_icon(string $name): string {

    $icons = [
        'home' => '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
        'user' => '<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/>',
        'lab' => '<path d="M9 3h6M10 3v7L4 20a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1l-6-10V3M7 15h10"/>',
        'career' => '<rect x="3" y="7" width="18" height="14" rx="2"/><path d="M8 7V4h8v3M3 13h18M10 13v3h4v-3"/>',
        'shield' => '<path d="M12 3 3 7v5c0 5 4 8 9 10 5-2 9-5 9-10V7z"/><path d="m8 12 3 3 5-6"/>',
        'settings' => '<circle cx="12" cy="12" r="4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>',
        'search' => '<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',
        'chevron' => '<path d="m9 6 6 6-6 6"/>',
        'menu' => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
        'external' => '<path d="M13 3h8v8M21 3 10 14M10 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-5"/>',
        'logout' => '<path d="M10 3H4v18h6M9 12h12m-5-5 5 5-5 5"/>',
        'file' => '<path d="M5 3h10l4 4v14H5zM14 3v5h5M8 12h8M8 16h8"/>',
        'arrow' => '<path d="M4 12h16m-6-6 6 6-6 6"/>',
        'linkedin' => '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M7 10v7M7 7h.01M11 17v-7m0 3c0-4 6-4 6 0v4"/>'
    ];

    return '<svg class="vc-icon" viewBox="0 0 24 24"'
        .' fill="none" stroke="currentColor"'
        .' stroke-width="1.7" stroke-linecap="round"'
        .' stroke-linejoin="round" aria-hidden="true">'
        .($icons[$name] ?? $icons['file'])
        .'</svg>';
}

function vc_escape($value): string {
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

function vc_groups(array $definitions = []): array {

    $portfolio = [];
    $cyberlab = [];

    foreach ($definitions as $key => $definition) {

        $item = [
            'label' => $definition['name'] ?? $key,
            'url' => '/admin/index.php?table='.rawurlencode($key),
            'key' => $key
        ];

        if ($key === 'projects') {
            $cyberlab[] = $item;
        } else {
            $portfolio[] = $item;
        }
    }

    return [
        'portfolio' => [
            'title' => 'Portfolio',
            'icon' => 'user',
            'description' => 'Identite professionnelle, CV et parcours.',
            'items' => $portfolio
        ],
        'cyberlab' => [
            'title' => 'CyberLab',
            'icon' => 'lab',
            'description' => 'Projets techniques et documentation.',
            'items' => $cyberlab
        ],
        'career' => [
            'title' => 'Carrière',
            'icon' => 'career',
            'description' => 'Recherche d’emploi et presence LinkedIn.',
            'items' => [
                ['label'=>'Job Search Manager',
                 'url'=>'/admin/jobsearch.php'],
                ['label'=>'Candidatures',
                 'url'=>'/admin/jobsearch-manage.php?module=applications'],
                ['label'=>'LinkedIn Connect',
                 'url'=>'/admin/linkedin.php'],
                ['label'=>'LinkedIn Publisher',
                 'url'=>'/admin/linkedin-publisher.php']
            ]
        ],
        'security' => [
            'title' => 'Cybersécurité',
            'icon' => 'shield',
            'description' => 'Supervision, renseignement et menaces.',
            'items' => [
                ['label'=>'Valmis Intelligence',
                 'url'=>'/admin/intelligence.php'],
                ['label'=>'Network Intelligence',
                 'url'=>'/admin/network.php'],
                ['label'=>'Threat Map SOC',
                 'url'=>'/admin/threatmap.php'],
                ['label'=>'GeoIP Intelligence',
                 'url'=>'/admin/geoip.php']
            ]
        ],
        'system' => [
            'title' => 'Système',
            'icon' => 'settings',
            'description' => 'Infrastructure, confidentialite et conformite.',
            'items' => [
                ['label'=>'Privacy & Compliance',
                 'url'=>'/admin/privacy.php'],
                ['label'=>'Reverse Proxy Manager',
                 'url'=>'/admin/reverse-proxy.php']
            ]
        ]
    ];
}

function vc_navigation(
    array $definitions,
    string $current = 'dashboard'
): void {

    $groups = vc_groups($definitions);
    ?>

    <aside class="vc-sidebar" id="vc-sidebar">

        <div class="vc-brand">
            <a href="/admin/index.php" class="vc-brand-link">
                <span class="vc-logo">V</span>
                <span class="vc-brand-text">
                    <strong>VALMIS</strong>
                    <small>Management Console</small>
                </span>
            </a>

            <button type="button"
                    class="vc-toggle"
                    id="vc-toggle"
                    aria-label="Reduire ou agrandir le menu"
                    aria-expanded="true">
                <?= vc_icon('menu') ?>
            </button>
        </div>

        <div class="vc-search">
            <?= vc_icon('search') ?>
            <input id="vc-search"
                   type="search"
                   placeholder="Rechercher..."
                   aria-label="Rechercher un module"
                   autocomplete="off">
            <kbd>Ctrl K</kbd>
        </div>

        <nav class="vc-nav" aria-label="Navigation principale">

            <a class="vc-home <?= $current === 'dashboard'
                ? 'vc-active' : '' ?>"
               href="/admin/index.php?table=dashboard">
                <?= vc_icon('home') ?>
                <span>Vue d’ensemble</span>
            </a>

            <div class="vc-section-label">
                ESPACES DE TRAVAIL
            </div>

            <?php foreach ($groups as $id => $group): ?>

                <?php
                if (!$group['items']) continue;

                $active = false;

                foreach ($group['items'] as $item) {
                    if ((
    ($item['key'] ?? null) === $current
    || ($item['url'] ?? null) === $current
)) {
                        $active = true;
                    }
                }
                ?>

                <details class="vc-group"
                         data-group="<?= vc_escape($id) ?>"
                         <?= $active ? 'open data-active="1"' : '' ?>>

                    <summary>
                        <?= vc_icon($group['icon']) ?>
                        <span><?= vc_escape($group['title']) ?></span>
                        <span class="vc-chevron">
                            <?= vc_icon('chevron') ?>
                        </span>
                    </summary>

                    <div class="vc-submenu">

                    <?php foreach ($group['items'] as $item): ?>

                        <a class="vc-link <?= 
                            (
    ($item['key'] ?? null) === $current
    || ($item['url'] ?? null) === $current
)
                                ? 'vc-active' : '' ?>"
                           href="<?= vc_escape($item['url']) ?>">

                            <span class="vc-dot"></span>
                            <span><?= vc_escape($item['label']) ?></span>

                        </a>

                    <?php endforeach; ?>

                    </div>
                </details>

            <?php endforeach; ?>

            <p class="vc-no-results" hidden>
                Aucun module trouvé.
            </p>

        </nav>

        <div class="vc-sidebar-footer">

            <a href="/" target="_blank" rel="noopener">
                <?= vc_icon('external') ?>
                <span>Voir le site public</span>
            </a>

            <a href="/admin/logout.php">
                <?= vc_icon('logout') ?>
                <span>Déconnexion</span>
            </a>

            <div class="vc-private">
                Administration privée
            </div>

        </div>
    </aside>

    <?php
}

function vc_dashboard(array $definitions): void {

    $groups = vc_groups($definitions);

    ?>

    <section class="vc-dashboard">

        <div class="vc-welcome">
            <div>
                <span class="vc-kicker">
                    VALMIS / MANAGEMENT CONSOLE
                </span>
                <h2>Centre de pilotage</h2>
                <p>Retrouvez vos espaces de travail
                   depuis une interface unique.</p>
            </div>
            <span class="vc-local">Espace privé</span>
        </div>

        
    <!-- VALMIS LIVE KPI START -->
    <?php
    $vcMetrics = [
        ['Projets CyberLab', 'projects', 'lab',
         '/admin/index.php?table=projects'],
        ['Compétences', 'skills', 'user',
         '/admin/index.php?table=skills'],
        ['Candidatures', 'jobsearch_applications', 'career',
         '/admin/jobsearch.php'],
        ['Sujets LinkedIn', 'jobsearch_linkedin', 'linkedin',
         '/admin/linkedin-publisher.php']
    ];
    ?>

    <div class="vc-kpis">

        <?php foreach ($vcMetrics as $metric): ?>

            <?php
            $value = '—';

            try {
                $value = (int)db()->query(
                    'SELECT COUNT(*) FROM `'.$metric[1].'`'
                )->fetchColumn();
            } catch (Throwable $exception) {
                // Un indicateur indisponible ne bloque pas la page.
            }
            ?>

            <a class="vc-kpi"
               href="<?= vc_escape($metric[3]) ?>">
                <?= vc_icon($metric[2]) ?>
                <strong><?= vc_escape($value) ?></strong>
                <span><?= vc_escape($metric[0]) ?></span>
            </a>

        <?php endforeach; ?>

    </div>

    <h3 class="vc-workspace-heading">
        Espaces de travail
    </h3>
    <!-- VALMIS LIVE KPI END -->

    <div class="vc-workspaces">

            <?php foreach ($groups as $id => $group): ?>

                <?php if (!$group['items']) continue; ?>

                <article class="vc-workspace"
                         data-space="<?= vc_escape($id) ?>">

                    <div class="vc-workspace-icon">
                        <?= vc_icon($group['icon']) ?>
                    </div>

                    <h3><?= vc_escape($group['title']) ?></h3>

                    <p><?= vc_escape($group['description']) ?></p>

                    <div class="vc-workspace-links">

                    <?php foreach ($group['items'] as $item): ?>

                        <a href="<?= vc_escape($item['url']) ?>">
                            <span><?= vc_escape($item['label']) ?></span>
                            <?= vc_icon('arrow') ?>
                        </a>

                    <?php endforeach; ?>

                    </div>

                </article>

            <?php endforeach; ?>

        </div>

        <div class="vc-quick-actions">

            <h3>Accès rapides</h3>

            <div class="vc-quick-grid">

                <a href="/admin/jobsearch-manage.php?module=applications">
                    <?= vc_icon('career') ?>
                    Candidatures
                </a>

                <a href="/admin/linkedin-publisher.php">
                    <?= vc_icon('linkedin') ?>
                    Rédiger une publication
                </a>

                <a href="/admin/index.php?table=projects">
                    <?= vc_icon('lab') ?>
                    Gérer les projets
                </a>

                <a href="/admin/threatmap.php">
                    <?= vc_icon('shield') ?>
                    Consulter les menaces
                </a>

            </div>

        </div>

        

    </section>

    <?php
}
