<?php

namespace Tests\Support;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Un petit parc sur le SQLite du harnais : deux machines, l'une attribuee au
 * compte de test (`srv-a-moi`), l'autre non (`srv-pas-a-moi`), et les tables
 * que lisent les pages bornees au perimetre.
 *
 * Les colonnes sont celles que le code LIT, pas tout `mysql/init.sql` : une
 * doublure complete serait une seconde description du schema a tenir a jour.
 */
trait ParcDeTest
{
    protected const A_MOI = 1;
    protected const PAS_A_MOI = 2;
    protected const AUTRE_COMPTE = 5;
    protected const AUTEUR_VISIBLE = 6;

    /**
     * Le role vit AUSSI en base : `CompteEnVigueur` le relit a chaque requete
     * et remplace celui de la session. Le poser des deux cotes.
     */
    protected function connecte(int $roleId, array $permissions = [], int $idCompte = self::COMPTE): static
    {
        DB::table('users')->where('id', $idCompte)->update(['role_id' => $roleId]);

        return parent::connecte($roleId, $permissions, $idCompte);
    }

    protected function poseLeParc(int $compte): void
    {
        Schema::create('machines', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name');
            $t->string('ip')->default('192.0.2.1');
            $t->integer('port')->default(22);
            $t->string('user')->default('admin');
            $t->string('password')->nullable();
            $t->string('root_password')->nullable();
            $t->string('environment')->nullable();
            $t->string('criticality')->nullable();
            $t->string('network_type')->nullable();
            $t->string('online_status')->nullable();
            $t->string('lifecycle_status')->nullable();
            $t->date('retire_date')->nullable();
            $t->integer('platform_key_deployed')->default(0);
            $t->dateTime('platform_key_deployed_at')->nullable();
            $t->integer('ssh_password_required')->default(0);
            $t->integer('service_account_deployed')->default(0);
            $t->dateTime('service_account_deployed_at')->nullable();
            $t->integer('cleanup_users')->default(0);
            $t->dateTime('last_checked')->nullable();
            $t->string('linux_version')->nullable();
            $t->dateTime('maj_secu_date')->nullable();
            $t->dateTime('maj_secu_last_exec_date')->nullable();
            $t->dateTime('last_reboot')->nullable();
        });
        Schema::create('user_machine_access', function (Blueprint $t) {
            $t->integer('user_id');
            $t->integer('machine_id');
        });
        if (! Schema::hasTable('users')) {
            Schema::create('users', function (Blueprint $t) {
                $t->increments('id');
                $t->string('name');
                $t->integer('active')->default(1);
                $t->integer('role_id')->default(1);
            });
        }
        Schema::create('fail2ban_status', function (Blueprint $t) {
            $t->integer('server_id');
            $t->integer('installed')->default(0);
            $t->integer('running')->default(0);
            $t->integer('total_banned')->default(0);
            $t->dateTime('last_checked')->nullable();
        });
        Schema::create('fail2ban_history', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('server_id');
            $t->string('performed_by')->default('system');
        });
        Schema::create('machine_tags', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('tag');
        });
        Schema::create('iptables_history', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('server_id');
            $t->text('rules_v4')->nullable();
            $t->text('rules_v6')->nullable();
            $t->string('changed_by')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('iptables_rules', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('server_id');
            $t->text('rules_v4')->nullable();
            $t->text('rules_v6')->nullable();
            $t->dateTime('updated_at')->nullable();
        });
        Schema::create('cve_scans', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->dateTime('scan_date')->nullable();
            foreach (['packages_scanned', 'cve_count', 'critical_count', 'high_count', 'medium_count', 'low_count'] as $c) {
                $t->integer($c)->default(0);
            }
            $t->float('min_cvss')->default(7);
            $t->string('status')->default('completed');
        });
        Schema::create('cve_findings', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('scan_id')->index();
            $t->string('cve_id');
            $t->string('package_name')->default('openssl');
            $t->string('package_version')->default('3.0.2');
            $t->float('cvss_score')->default(7.5);
            $t->string('severity')->nullable();
            $t->text('summary')->nullable();
            $t->float('epss_score')->nullable();
            $t->integer('kev')->default(0);
            $t->date('kev_date_added')->nullable();
            $t->float('priority_score')->nullable();
            $t->string('priority_label')->nullable();
        });
        Schema::create('cve_remediation', function (Blueprint $t) {
            $t->increments('id');
            $t->string('cve_id', 50);
            $t->integer('machine_id');
            $t->string('status')->default('open');
            $t->timestamp('resolved_at')->nullable();
            $t->timestamp('updated_at')->nullable();
            $t->unique(['cve_id', 'machine_id']);
        });

        // La barre du portail compte les notifications non lues.
        Schema::create('notifications', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->default(0);
            $t->string('type')->default('info');
            $t->string('title')->default('');
            $t->text('message')->nullable();
            $t->string('link')->nullable();
            $t->timestamp('read_at')->nullable();
            $t->timestamp('created_at')->nullable();
        });
        Schema::create('notification_user_state', function (Blueprint $t) {
            $t->integer('notification_id');
            $t->integer('user_id');
            $t->timestamp('read_at')->nullable();
            $t->timestamp('hidden_at')->nullable();
        });

        // SQLite ne connait pas FIELD(), que le tri des severites emploie.
        $pdo = DB::connection()->getPdo();
        $field = static function ($valeur, ...$liste) {
            $i = array_search($valeur, $liste, true);

            return $i === false ? 0 : $i + 1;
        };
        method_exists($pdo, 'createFunction')
            ? $pdo->createFunction('FIELD', $field, -1)
            : $pdo->sqliteCreateFunction('FIELD', $field, -1);

        DB::table('machines')->insert([
            ['id' => self::A_MOI, 'name' => 'srv-a-moi', 'ip' => '192.0.2.1'],
            ['id' => self::PAS_A_MOI, 'name' => 'srv-pas-a-moi', 'ip' => '192.0.2.2'],
        ]);
        DB::table('user_machine_access')->insert(['user_id' => $compte, 'machine_id' => self::A_MOI]);
        DB::table('users')->insert([
            ['id' => self::AUTRE_COMPTE, 'name' => 'autre-compte-du-portail', 'active' => 1, 'role_id' => 1],
            ['id' => self::AUTEUR_VISIBLE, 'name' => 'auteur-sur-ma-machine', 'active' => 1, 'role_id' => 2],
            ['id' => $compte, 'name' => 'moi', 'active' => 1, 'role_id' => 1],
        ]);
        DB::table('machine_tags')->insert([
            ['machine_id' => self::A_MOI, 'tag' => 'etiquette-visible'],
            ['machine_id' => self::PAS_A_MOI, 'tag' => 'etiquette-secrete'],
        ]);
        DB::table('fail2ban_history')->insert([
            ['server_id' => self::A_MOI, 'performed_by' => (string) self::AUTEUR_VISIBLE],
            ['server_id' => self::PAS_A_MOI, 'performed_by' => (string) self::AUTRE_COMPTE],
        ]);
        DB::table('cve_scans')->insert([
            ['id' => 10, 'machine_id' => self::A_MOI, 'scan_date' => '2026-12-01 10:00:00', 'cve_count' => 1],
            ['id' => 11, 'machine_id' => self::A_MOI, 'scan_date' => '2026-12-02 10:00:00', 'cve_count' => 1],
            ['id' => 20, 'machine_id' => self::PAS_A_MOI, 'scan_date' => '2026-12-01 10:00:00', 'cve_count' => 1],
            ['id' => 21, 'machine_id' => self::PAS_A_MOI, 'scan_date' => '2026-12-02 10:00:00', 'cve_count' => 1],
        ]);
        DB::table('cve_findings')->insert([
            ['scan_id' => 10, 'cve_id' => 'CVE-2026-0001', 'severity' => 'HIGH'],
            ['scan_id' => 11, 'cve_id' => 'CVE-2026-0001', 'severity' => 'HIGH'],
            ['scan_id' => 20, 'cve_id' => 'CVE-2026-0002', 'severity' => 'HIGH'],
            ['scan_id' => 21, 'cve_id' => 'CVE-2026-0002', 'severity' => 'HIGH'],
        ]);
        DB::table('iptables_history')->insert([
            ['id' => 30, 'server_id' => self::A_MOI, 'rules_v4' => '*filter A', 'created_at' => '2026-12-01 10:00:00'],
            ['id' => 31, 'server_id' => self::PAS_A_MOI, 'rules_v4' => '*filter AUTRE', 'created_at' => '2026-12-01 10:00:00'],
        ]);
        DB::table('iptables_rules')->insert([
            ['server_id' => self::A_MOI, 'rules_v4' => '*filter regles-a-moi'],
            ['server_id' => self::PAS_A_MOI, 'rules_v4' => '*filter regles-pas-a-moi'],
        ]);
    }
}
