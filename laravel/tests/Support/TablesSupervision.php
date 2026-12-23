<?php

namespace Tests\Support;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Les tables du module supervision avec les VRAIES contraintes des migrations
 * 022, 023, 024, 039 et 073 : les colonnes `NOT NULL` le restent, avec leur
 * defaut. Declarees `nullable`, elles laissaient passer une ecriture que la base
 * refuse (erreur 500 a la premiere configuration).
 */
trait TablesSupervision
{
    protected function poseConfigurationSupervision(bool $avecTlsCentreon = true): void
    {
        Schema::create('supervision_config', function (Blueprint $t) use ($avecTlsCentreon) {
            $t->increments('id');
            $t->enum('platform', ['zabbix', 'centreon', 'prometheus', 'telegraf'])->default('zabbix');
            $t->string('agent_type', 50)->default('zabbix-agent2');
            $t->string('agent_version', 20)->default('7.0');
            $t->string('zabbix_server')->nullable();
            $t->string('zabbix_server_active')->nullable();
            $t->integer('listen_port')->default(10050);
            $t->string('hostname_pattern')->default('{machine.name}');
            $t->enum('tls_connect', ['unencrypted', 'psk', 'cert'])->default('unencrypted');
            $t->enum('tls_accept', ['unencrypted', 'psk', 'cert'])->default('unencrypted');
            $t->string('tls_psk_identity')->nullable();
            $t->string('tls_psk_value', 512)->nullable();
            $t->string('host_metadata_template', 512)->nullable();
            $t->text('extra_config')->nullable();
            $t->string('centreon_host')->nullable();
            $t->integer('centreon_port')->nullable()->default(4317);
            if ($avecTlsCentreon) {
                $t->integer('centreon_tls_insecure')->default(0);
            }
            $t->string('prometheus_listen', 50)->nullable()->default(':9100');
            $t->text('prometheus_collectors')->nullable();
            $t->string('telegraf_output_url')->nullable();
            $t->string('telegraf_output_token', 512)->nullable();
            $t->string('telegraf_output_org', 100)->nullable();
            $t->string('telegraf_output_bucket', 100)->nullable();
            $t->text('telegraf_inputs')->nullable();
            $t->timestamp('updated_at')->nullable();
            $t->integer('updated_by')->nullable();
        });
    }

    protected function poseReglagesSupervision(): void
    {
        Schema::create('supervision_overrides', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('param_name', 100);
            $t->text('param_value');
            $t->primary(['machine_id', 'param_name']);
        });
    }

    protected function poseProfilsSupervision(): void
    {
        Schema::create('supervision_metadata_profiles', function (Blueprint $t) {
            $t->increments('id');
            $t->string('platform', 32)->default('zabbix');
            $t->string('name', 100);
            foreach (['description', 'host_metadata', 'zabbix_server', 'zabbix_server_active', 'zabbix_proxy'] as $c) {
                $t->string($c)->nullable();
            }
            $t->integer('listen_port')->nullable();
            $t->string('tls_connect', 32)->nullable();
            $t->string('tls_accept', 32)->nullable();
            $t->text('notes')->nullable();
            $t->unique(['platform', 'name'], 'uk_platform_name');
        });
        Schema::create('machine_supervision_profile', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('platform', 32)->default('zabbix');
            $t->integer('profile_id');
            $t->primary(['machine_id', 'platform']);
        });
        Schema::create('supervision_agents', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('platform', 32);
            $t->string('agent_version', 50)->nullable();
            $t->boolean('config_deployed')->default(false);
            $t->primary(['machine_id', 'platform']);
        });
    }

    /** Toutes les tables que la page de supervision lit. */
    protected function poseLaSupervision(): void
    {
        $this->poseConfigurationSupervision();
        $this->poseReglagesSupervision();
        $this->poseProfilsSupervision();
    }
}
