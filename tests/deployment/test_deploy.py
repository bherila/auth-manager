import base64
import fcntl
import hashlib
import json
import importlib.util
import io
from pathlib import Path
import subprocess
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('identity_deploy', Path(__file__).resolve().parents[2] / 'scripts/deployment/deploy.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class IdentityDeployTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve() / 'auth-manager-staging'
        self.root.mkdir()
        for ancestor in (self.root, Path(self.directory.name)):
            ancestor.chmod(0o755)
        self.url = 'https://identity.example.test'
        (self.root / '.identity-instance').write_text('staging ' + self.url)
        (self.root / 'shared/storage/app/private/oauth').mkdir(parents=True)
        (self.root / 'shared/.env').write_text('SYNTHETIC_CONFIGURATION=true')
        for key in ('oauth-private.key', 'oauth-public.key'):
            (self.root / 'shared/storage/app/private/oauth' / key).write_text('synthetic-key')
        self.old_sha = 'a' * 40
        self.sha = 'b' * 40
        self.engine_sha = 'c' * 40
        self.release_id = self.sha + '-123-1'
        self.previous = self.root / 'releases' / (self.old_sha + '-122-1')
        (self.previous / 'public').mkdir(parents=True)
        (self.previous / 'public/deployment-revision.txt').write_text(self.old_sha)
        (self.root / 'releases').chmod(0o755)
        (self.previous / 'public/deployment-release.txt').write_text(self.previous.name)
        (self.root / 'current').symlink_to(self.previous)
        (self.root / 'incoming').mkdir()
        self.policy = {
            'contract_version': 3, 'environment': 'staging', 'url': self.url,
            'database': 'auth_manager_staging', 'database_user': 'auth_manager_staging',
            'database_host': '127.0.0.1', 'database_port': 3306, 'database_socket': None,
            'application_name': 'Example Identity', 'profile': 'bherila', 'branding': {
                'enabled': True, 'logo_light': '/branding/logo-light.svg',
                'logo_dark': '/branding/logo-dark.svg', 'favicon': '/branding/favicon.ico',
                'stylesheet': '/branding/theme.css',
            },
        }
        self.policy_path = self.root / '.deployment-policy.json'
        self.policy_path.write_text(json.dumps(self.policy))
        self.policy_path.chmod(0o600)
        policy_owner = patch.object(MODULE.os, 'geteuid', return_value=self.policy_path.stat().st_uid + 1)
        policy_owner.start()
        self.addCleanup(policy_owner.stop)
        self.engine_path = self.root / 'incoming' / (self.release_id + '.engine-' + self.engine_sha + '.py')
        self.engine_path.write_text('# synthetic engine fixture')
        self.engine_path.chmod(0o400)
        engine = patch.object(MODULE, '__file__', str(self.engine_path))
        engine.start()
        self.addCleanup(engine.stop)
        self.archive = self.bundle(self.sha, self.release_id)

    def bundle(self, sha, release_id):
        archive = self.root / 'incoming' / (release_id + '.tar.gz')
        with tarfile.open(archive, 'w:gz') as bundle:
            entry = tarfile.TarInfo('public/deployment-revision.txt')
            payload = sha.encode()
            entry.size = len(payload)
            bundle.addfile(entry, io.BytesIO(payload))
            entry = tarfile.TarInfo('public/deployment-release.txt')
            entry.size = len(release_id)
            bundle.addfile(entry, io.BytesIO(release_id.encode()))
            for name in ('logo-light.svg', 'logo-dark.svg', 'favicon.ico', 'theme.css'):
                entry = tarfile.TarInfo('public/branding/' + name)
                entry.size = 9
                bundle.addfile(entry, io.BytesIO(b'synthetic'))
        return archive

    def digest(self, release_id):
        archive = self.root / 'incoming' / (release_id + '.tar.gz')
        return hashlib.sha256(archive.read_bytes()).hexdigest()

    def invoke(self, operation, *, sha=None, release_id=None, **options):
        sha = sha or self.sha
        release_id = release_id or self.release_id
        options.setdefault('sign_in_approval', f'{MODULE.SIGN_IN_FLOOR}:{sha}:{self.old_sha}')
        operation(self.root, 'staging', release_id, sha, self.url, 'auth_manager_staging',
                  self.engine_sha, self.digest(release_id), **options)

    def deploy(self, **options):
        self.invoke(MODULE.deploy, **options)

    def inherit_guarded_maintenance(self):
        """A first guarded activation fails before switching with an unapproved predecessor."""
        maintenance = self.root / 'shared/storage/framework/down'
        def runner(*args, cwd=None):
            if 'migrate' in args:
                raise RuntimeError('synthetic first migration failure')
            if 'down' in args:
                maintenance.write_text('synthetic inherited maintenance')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health') as health:
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True)
        health.assert_not_called()
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertTrue(maintenance.exists())
        return maintenance

    def second_release(self):
        sha = 'e' * 40
        release_id = sha + '-124-1'
        self.bundle(sha, release_id)
        return sha, release_id

    def recovery_runner(self, maintenance, failing, commands, fail_up=False):
        def runner(*args, cwd=None):
            commands.append((args, cwd))
            if failing in args:
                raise RuntimeError('synthetic second preparation failure')
            if 'up' in args:
                if fail_up:
                    raise RuntimeError('synthetic up failure')
                maintenance.unlink()
            if 'down' in args:
                maintenance.write_text('synthetic maintenance')
        return runner

    def test_orchestrator_proves_each_source_against_the_independent_sign_in_floor(self):
        history = self.root / 'history'
        history.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(history), *args], text=True).strip()
        git('init', '-q')
        def commit(name):
            git('-c', 'user.name=Example', '-c', 'user.email=operator@example.test',
                'commit', '--allow-empty', '--no-gpg-sign', '-qm', name)
            return git('rev-parse', 'HEAD')
        old = commit('Domain rules only')
        partial = commit('Application minimums')
        bridge = commit('Required address rules')
        target = commit('Next release')
        with patch.object(MODULE, 'SIGN_IN_FLOOR', bridge):
            self.assertEqual(MODULE.approve_sign_in(history, target, [bridge]), f'{bridge}:{target}:{bridge}')
            self.assertEqual(MODULE.approve_sign_in(history, bridge, [target]), f'{bridge}:{bridge}:{target}')
            for incompatible in [old, partial, 'HEAD', bridge[:12]]:
                with self.subTest(source=incompatible):
                    with self.assertRaises(RuntimeError):
                        MODULE.approve_sign_in(history, incompatible, [bridge])
                    with self.assertRaises(RuntimeError):
                        MODULE.approve_sign_in(history, target, [bridge, incompatible])
            # A local replacement must not make an older commit appear compatible.
            git('replace', old, target)
            with self.assertRaises(RuntimeError):
                MODULE.approve_sign_in(history, old, [])
            (history / '.git/shallow').write_text(bridge + '\n')
            with self.assertRaisesRegex(RuntimeError, 'full history'):
                MODULE.approve_sign_in(history, target, [bridge])

    def test_missing_stale_or_retargeted_approval_fails_before_launch_and_activation(self):
        for approval in [None, '', f'{self.old_sha}:{self.sha}', f'{MODULE.SIGN_IN_FLOOR}:{self.old_sha}',
                         f'{MODULE.SIGN_IN_FLOOR}:{self.sha}:broken']:
            with self.subTest(approval=approval), patch.object(MODULE.subprocess, 'run') as launch, \
                    patch.object(MODULE, 'run') as run, patch.object(MODULE, 'point_current') as switch:
                with self.assertRaisesRegex(RuntimeError, 'sign-in approval'):
                    self.invoke(MODULE.launch_worker, sign_in_approval=approval)
                self.assertFalse(MODULE.status_path(self.root, self.release_id).exists())
                with self.assertRaisesRegex(RuntimeError, 'sign-in approval'):
                    self.invoke(MODULE.worker, sign_in_approval=approval)
                self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')
                MODULE.status_path(self.root, self.release_id).unlink()
                launch.assert_not_called()
                run.assert_not_called()
                switch.assert_not_called()

    def test_unapproved_bridge_stays_serving_until_recovery_is_proven(self):
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'point_current') as switch:
            with self.assertRaisesRegex(RuntimeError, 'recovery release'):
                self.deploy(sign_in_approval=f'{MODULE.SIGN_IN_FLOOR}:{self.sha}')
            run.assert_not_called()
            switch.assert_not_called()
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertFalse((self.root / 'releases' / self.release_id).exists())

    def test_sign_in_approval_is_required_even_with_operator_approval_and_changing_policy(self):
        # The engine must not decide based on a stale preflight read. A policy
        # can be tightened while the new candidate is serving its first request.
        settings = self.root / 'shared/storage/synthetic-policies.json'
        for address, minimum, refresh in [(False, None, None), (True, None, None),
                                          (False, 'mfa', None), (True, 'mfa', 'mfa')]:
            for compatible in (True, False):
                settings.write_text('{}')
                policy = {'required': ['person@example.test'] if address else [],
                          'minimum_sign_in': minimum, 'minimum_sign_in_on_refresh': refresh}
                def health(url, sha, release_id):
                    if sha == self.sha:
                        settings.write_text(json.dumps(policy))
                        raise RuntimeError('synthetic failure')
                    self.assertEqual(sha, self.old_sha)
                approval = f'{MODULE.SIGN_IN_FLOOR}:{self.sha}'
                if compatible:
                    approval += ':' + self.old_sha
                with self.subTest(policy=policy, compatible=compatible), patch.object(MODULE, 'run') as run, \
                        patch.object(MODULE, 'health', health), patch.object(MODULE, 'point_current', wraps=MODULE.point_current) as switch:
                    with self.assertRaisesRegex(RuntimeError, 'synthetic failure'):
                        self.deploy(require_safe_rollback=True, safe_rollback_revisions=[self.old_sha],
                                    sign_in_approval=approval)
                    candidate = self.root / 'releases' / self.release_id
                    self.assertEqual([event.args[1] for event in switch.call_args_list],
                                     [candidate, self.previous] if compatible else [candidate])
                    self.assertEqual(json.loads(settings.read_text()), policy)
                    self.assertEqual(any('restart' in call.args for call in run.call_args_list), compatible)
                    if not compatible:
                        run.assert_any_call('php', 'artisan', 'down', '--retry=60', '--no-interaction', cwd=candidate)
                        run.assert_any_call('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')
                MODULE.point_current(self.root, self.previous)
                shutil.rmtree(candidate)

    def test_inconsistent_approved_marker_cannot_restore_an_incompatible_release(self):
        def health(*args):
            (self.previous / 'public/deployment-revision.txt').write_text(self.sha)
            raise RuntimeError('synthetic failure')
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health', health):
            with self.assertRaisesRegex(RuntimeError, 'synthetic failure'):
                self.deploy()
            self.assertEqual((self.root / 'current').resolve().name, self.release_id)
            run.assert_any_call('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')

    def test_ordinary_retry_after_unproven_rollback_requires_guarded_recovery(self):
        maintenance = self.root / 'shared/storage/framework/down'
        def health(*args):
            (self.previous / 'public/deployment-revision.txt').unlink()
            raise RuntimeError('synthetic failure')
        commands = []
        with patch.object(MODULE, 'run', self.recovery_runner(maintenance, None, commands)), \
                patch.object(MODULE, 'health', health):
            with self.assertRaisesRegex(RuntimeError, 'synthetic failure'):
                self.deploy()
        self.assertTrue(maintenance.exists())
        sha, release_id = self.second_release()
        approval = f'{MODULE.SIGN_IN_FLOOR}:{sha}:{self.sha}'
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health') as healthy:
            with self.assertRaisesRegex(RuntimeError, 'require-safe-rollback'):
                self.invoke(MODULE.deploy, release_id=release_id, sha=sha, sign_in_approval=approval)
            run.assert_not_called()
            healthy.assert_not_called()
        self.assertTrue(maintenance.exists())
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)
        with patch.object(MODULE, 'run', self.recovery_runner(maintenance, None, commands)), \
                patch.object(MODULE, 'health') as healthy:
            self.invoke(MODULE.deploy, release_id=release_id, sha=sha, sign_in_approval=approval,
                        require_safe_rollback=True, safe_rollback_revisions=[self.sha])
            healthy.assert_called_once_with(self.url, sha, release_id)
        self.assertFalse(maintenance.exists())

    def test_laravel_maintenance_also_requires_guarded_recovery_without_a_file(self):
        overrides = {'synthetic.maintenance': True}
        reason = self.assert_php_preflight(overrides, expected_success=False)
        self.assertIn('require-safe-rollback', reason)
        self.assert_php_preflight(overrides, expected_success=True, guarded=True)

    def test_guarded_stop_permission_is_proved_without_stopping_before_any_schema_or_pointer_change(self):
        commands = []
        def runner(*args, cwd=None):
            commands.append(args)
            if args == ('sudo', '-n', '-l', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service'):
                raise PermissionError('synthetic denied stop rule')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health') as health:
            with self.assertRaises(PermissionError):
                self.deploy(require_safe_rollback=True)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertFalse((self.root / 'releases' / self.release_id).exists())
        self.assertEqual(commands, [('sudo', '-n', '-l', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')])
        health.assert_not_called()

    def test_guarded_health_failure_never_restores_an_unapproved_previous_source(self):
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health', side_effect=RuntimeError('synthetic health failure')) as health:
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True, safe_rollback_revisions=['d' * 40])
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)
        health.assert_called_once_with(self.url, self.sha, self.release_id)
        run.assert_any_call('php', 'artisan', 'down', '--retry=60', '--no-interaction', cwd=self.root / 'releases' / self.release_id)
        run.assert_any_call('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')

    def test_guarded_failure_restores_only_the_exact_approved_previous_source(self):
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health', side_effect=[RuntimeError('synthetic failure'), None]) as health:
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(health.call_args_list[-1].args, (self.url, self.old_sha, self.previous.name))
        self.assertFalse(any('down' in call.args for call in run.call_args_list))

    def test_guarded_missing_malformed_or_oversized_previous_markers_keep_maintenance(self):
        marker = self.previous / 'public/deployment-revision.txt'
        for content in [None, 'unknown', 'A' * 40, self.old_sha + '\nextra', self.old_sha * 5]:
            with self.subTest(content=content):
                if content is None:
                    marker.unlink()
                else:
                    marker.write_text(content)
                with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health', side_effect=RuntimeError('synthetic failure')):
                    with self.assertRaises(RuntimeError):
                        self.deploy(require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
                self.assertEqual((self.root / 'current').resolve().name, self.release_id)
                run.assert_any_call('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')
                (self.root / 'current').unlink()
                (self.root / 'current').symlink_to(self.previous)
                shutil.rmtree(self.root / 'releases' / self.release_id)

    def test_guarded_aliased_previous_marker_is_not_source_evidence(self):
        marker = self.previous / 'public/deployment-revision.txt'
        marker.unlink()
        external = self.root / 'synthetic-source-marker'
        external.write_text(self.old_sha)
        marker.symlink_to(external)
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=RuntimeError('synthetic failure')):
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)

    def test_guarded_pointer_race_checks_the_actual_previous_under_the_activation_lock(self):
        # The workflow approved A, then another activation made D current before
        # this worker acquired its lock. An earlier workflow read cannot authorize D.
        raced = self.root / 'releases' / ('d' * 40 + '-122-2')
        (raced / 'public').mkdir(parents=True)
        (raced / 'public/deployment-revision.txt').write_text('d' * 40)
        MODULE.point_current(self.root, raced)
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health', side_effect=RuntimeError('synthetic failure')) as health:
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)
        health.assert_called_once_with(self.url, self.sha, self.release_id)
        run.assert_any_call('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')

    def test_guarded_migration_failure_keeps_an_unapproved_old_pointer_in_maintenance(self):
        commands = []
        def runner(*args, cwd=None):
            commands.append(args)
            if 'migrate' in args:
                raise RuntimeError('synthetic migration failure')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health') as health:
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertIn(('php', 'artisan', 'down', '--retry=60', '--no-interaction'), commands)
        self.assertIn(('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service'), commands)
        health.assert_not_called()

    def test_guarded_failure_removes_the_active_pointer_if_maintenance_cannot_be_set(self):
        commands = []
        def runner(*args, cwd=None):
            commands.append(args)
            if 'down' in args:
                raise RuntimeError('synthetic maintenance failure')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health', side_effect=RuntimeError('synthetic health failure')):
            with self.assertRaises(RuntimeError):
                self.deploy(require_safe_rollback=True)
        self.assertFalse((self.root / 'current').exists())
        self.assertFalse((self.root / 'current').is_symlink())
        self.assertIn(('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service'), commands)

    def test_guarded_success_clears_prior_shared_maintenance_before_health(self):
        maintenance = self.root / 'shared/storage/framework/down'
        maintenance.parent.mkdir(parents=True)
        maintenance.write_text('synthetic prior maintenance')
        def runner(*args, cwd=None):
            if 'up' in args:
                maintenance.unlink()
        def health(*_args):
            self.assertFalse(maintenance.exists(), 'A recovery attempt must not fail solely on its prior maintenance marker.')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health', health):
            self.deploy(require_safe_rollback=True)
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)

    def test_inherited_maintenance_is_cleared_when_an_approved_predecessor_is_restored(self):
        maintenance = self.inherit_guarded_maintenance()
        sha, release_id = self.second_release()
        for failing in ('migrate', 'config:cache', 'route:cache', 'view:cache'):
            with self.subTest(failing=failing):
                if not maintenance.exists():
                    maintenance.write_text('synthetic inherited maintenance')
                shutil.rmtree(self.root / 'releases' / release_id, ignore_errors=True)
                commands = []
                observed = []
                def health(url, expected_sha, expected_release):
                    observed.append((expected_sha, expected_release, maintenance.exists(), (self.root / 'current').resolve()))
                with patch.object(MODULE, 'run', self.recovery_runner(maintenance, failing, commands)), \
                        patch.object(MODULE, 'health', health):
                    with self.assertRaisesRegex(RuntimeError, 'synthetic second preparation failure'):
                        self.invoke(MODULE.deploy, release_id=release_id, sha=sha,
                                      require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
                self.assertEqual((self.root / 'current').resolve(), self.previous)
                self.assertFalse(maintenance.exists())
                # Health is checked once, for the restored predecessor, after maintenance cleared.
                self.assertEqual(observed, [(self.old_sha, self.previous.name, False, self.previous)])
                calls = [args for args, _cwd in commands]
                up = calls.index(('php', 'artisan', 'up', '--no-interaction'))
                # The approved predecessor's own code clears it, before its queue restarts.
                self.assertEqual(commands[up][1], self.previous)
                self.assertLess(up, calls.index(('sudo', '-n', '/usr/bin/systemctl', 'restart', 'auth-manager-queue.service')))
                self.assertIn(('sudo', '-n', '/usr/bin/systemctl', 'is-active', '--quiet', 'auth-manager-queue.service'), calls)
                self.assertFalse(any('down' in args for args in calls))

    def test_inherited_maintenance_stays_when_the_actual_predecessor_is_not_approved(self):
        maintenance = self.inherit_guarded_maintenance()
        sha, release_id = self.second_release()
        for approved in ([], ['d' * 40]):
            with self.subTest(approved=approved):
                shutil.rmtree(self.root / 'releases' / release_id, ignore_errors=True)
                commands = []
                with patch.object(MODULE, 'run', self.recovery_runner(maintenance, 'migrate', commands)), \
                        patch.object(MODULE, 'health') as health:
                    with self.assertRaises(RuntimeError):
                        self.invoke(MODULE.deploy, release_id=release_id, sha=sha,
                                      require_safe_rollback=True, safe_rollback_revisions=approved)
                health.assert_not_called()
                self.assertTrue(maintenance.exists())
                calls = [args for args, _cwd in commands]
                self.assertNotIn(('php', 'artisan', 'up', '--no-interaction'), calls)
                self.assertIn(('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service'), calls)
                self.assertNotIn(('sudo', '-n', '/usr/bin/systemctl', 'restart', 'auth-manager-queue.service'), calls)

    def test_inherited_maintenance_stays_with_a_raced_predecessor(self):
        maintenance = self.inherit_guarded_maintenance()
        raced = self.root / 'releases' / ('d' * 40 + '-122-2')
        (raced / 'public').mkdir(parents=True)
        (raced / 'public/deployment-revision.txt').write_text('d' * 40)
        MODULE.point_current(self.root, raced)
        sha, release_id = self.second_release()
        commands = []
        with patch.object(MODULE, 'run', self.recovery_runner(maintenance, 'migrate', commands)), \
                patch.object(MODULE, 'health') as health:
            with self.assertRaises(RuntimeError):
                self.invoke(MODULE.deploy, release_id=release_id, sha=sha,
                              require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        health.assert_not_called()
        self.assertTrue(maintenance.exists())
        self.assertEqual((self.root / 'current').resolve(), raced)
        self.assertNotIn(('php', 'artisan', 'up', '--no-interaction'), [args for args, _cwd in commands])

    def test_approved_recovery_keeps_the_queue_stopped_if_maintenance_cannot_be_cleared(self):
        maintenance = self.inherit_guarded_maintenance()
        sha, release_id = self.second_release()
        commands = []
        with patch.object(MODULE, 'run', self.recovery_runner(maintenance, 'migrate', commands, fail_up=True)), \
                patch.object(MODULE, 'health') as health:
            with self.assertRaisesRegex(RuntimeError, 'synthetic up failure'):
                self.invoke(MODULE.deploy, release_id=release_id, sha=sha,
                              require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        health.assert_not_called()
        self.assertTrue(maintenance.exists())
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertNotIn(('sudo', '-n', '/usr/bin/systemctl', 'restart', 'auth-manager-queue.service'), [args for args, _cwd in commands])

    def test_approved_recovery_from_inherited_maintenance_still_publishes_failure(self):
        maintenance = self.inherit_guarded_maintenance()
        sha, release_id = self.second_release()
        engine = self.root / 'incoming' / (release_id + '.engine-' + self.engine_sha + '.py')
        engine.write_text('# synthetic engine fixture')
        engine.chmod(0o400)
        MODULE.reserve_status(self.root, release_id, sha, self.engine_sha)
        commands = []
        with patch.object(MODULE, '__file__', str(engine)), patch.object(MODULE.signal, 'signal'), \
                patch.object(MODULE, 'run', self.recovery_runner(maintenance, 'config:cache', commands)), \
                patch.object(MODULE, 'health') as health:
            with self.assertRaises(RuntimeError):
                self.invoke(MODULE.worker, release_id=release_id, sha=sha,
                              require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        health.assert_called_once_with(self.url, self.old_sha, self.previous.name)
        self.assertFalse(maintenance.exists())
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        status = json.loads(MODULE.status_path(self.root, release_id).read_text())
        self.assertEqual(status['state'], 'failed')

    def test_guarded_detached_worker_enforces_the_source_guard_and_publishes_failure(self):
        MODULE.reserve_status(self.root, self.release_id, self.sha, self.engine_sha)
        with patch.object(MODULE, 'run'), patch.object(MODULE.signal, 'signal'), patch.object(MODULE, 'health', side_effect=RuntimeError('synthetic failure')):
            with self.assertRaises(RuntimeError):
                self.invoke(MODULE.worker,
                              require_safe_rollback=True, safe_rollback_revisions=['d' * 40])
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)
        status = json.loads(MODULE.status_path(self.root, self.release_id).read_text())
        self.assertEqual(status['state'], 'failed')

    def test_guarded_launch_carries_the_approved_source_list_to_the_detached_worker(self):
        with patch.object(MODULE.subprocess, 'run') as process:
            self.invoke(MODULE.launch_worker,
                                 require_safe_rollback=True, safe_rollback_revisions=[self.old_sha])
        command = process.call_args.args[0]
        self.assertEqual(command[command.index('--sign-in-approval') + 1],
                         ':'.join([MODULE.SIGN_IN_FLOOR, self.sha, self.old_sha]))
        self.assertIn('--require-safe-rollback', command)
        self.assertEqual(command[command.index('--safe-rollback-revision') + 1], self.old_sha)

    def test_guarded_invalid_or_unarmed_allowlists_fail_before_activation(self):
        for options in [dict(require_safe_rollback=True, safe_rollback_revisions=['invalid']),
                        dict(safe_rollback_revisions=[self.old_sha])]:
            with self.subTest(options=options), patch.object(MODULE, 'run') as run:
                with self.assertRaises(ValueError):
                    self.deploy(**options)
                run.assert_not_called()
        self.assertEqual((self.root / 'current').resolve(), self.previous)

    def test_migrations_and_caches_finish_before_public_switch(self):
        commands = []

        def runner(*args, cwd=None):
            commands.append(args)
            if args[0] == 'php':
                self.assertEqual((self.root / 'current').resolve(), self.previous)

        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health') as health:
            self.deploy()
        self.assertLess(commands.index(('php', 'artisan', 'migrate', '--force', '--no-interaction')),
                        commands.index(('php', 'artisan', 'config:cache')))
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)
        health.assert_called_once_with(self.url, self.sha, self.release_id)
        self.assertEqual((self.root / 'current/.env').resolve(), self.root / 'shared/.env')
        self.assertEqual((self.root / 'current/storage').resolve(), self.root / 'shared/storage')

    def carry_catalog(self):
        """Rebuild the candidate with a catalog beside the files every release has."""
        payload = b'{"catalog_version": 1}'
        with tarfile.open(self.archive, 'r:gz') as bundle:
            entries = [(member, bundle.extractfile(member).read()) for member in bundle.getmembers()]
        entry = tarfile.TarInfo('bootstrap/api-catalog.json')
        entry.size = len(payload)
        with tarfile.open(self.archive, 'w:gz') as bundle:
            for member, content in [*entries, (entry, payload)]:
                bundle.addfile(member, io.BytesIO(content))
        return payload

    def test_a_carried_api_catalog_is_checked_before_migrations_and_again_as_it_will_serve(self):
        check = ('php', 'artisan', 'auth-manager:apis:check', '--no-interaction')
        for carried in (False, True):
            commands = []
            if carried:
                self.sha, self.release_id = self.second_release()
                self.archive = self.root / 'incoming' / (self.release_id + '.tar.gz')
                self.carry_catalog()
            def runner(*args, cwd=None, stdout=None):
                commands.append(args)
                if args == check:
                    self.assertEqual((self.root / 'current').resolve(), previous)
                    self.assertEqual(cwd, self.root / 'releases' / self.release_id)
                    # The reasons for a refusal reach the release log.
                    self.assertIs(stdout, MODULE.sys.stderr)
            previous = (self.root / 'current').resolve()
            with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health'):
                self.deploy(sign_in_approval=f'{MODULE.SIGN_IN_FLOOR}:{self.sha}:{previous.name[:40]}')
            self.assertEqual(commands.count(check), 2 * int(carried))
            if carried:
                first = commands.index(check)
                self.assertEqual(commands[first - 1][:2], ('php', '-r'))
                self.assertEqual(commands[first + 1][:3], ('php', 'artisan', 'migrate'))
                self.assertEqual(commands[commands.index(check, first + 1) - 1], ('php', 'artisan', 'view:cache'))

    def test_a_refused_api_catalog_leaves_the_previous_release_untouched(self):
        self.carry_catalog()
        commands = []
        def runner(*args, cwd=None, stdout=None):
            commands.append(args)
            if 'auth-manager:apis:check' in args:
                raise subprocess.CalledProcessError(1, args)
        for guarded in (False, True):
            with self.subTest(guarded=guarded):
                commands.clear()
                shutil.rmtree(self.root / 'releases' / self.release_id, ignore_errors=True)
                with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health') as health:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.deploy(require_safe_rollback=guarded)
                self.assertEqual((self.root / 'current').resolve(), self.previous)
                self.assertFalse([args for args in commands if 'migrate' in args or 'down' in args or 'restart' in args])
                health.assert_not_called()

    def test_php_preflight_requires_a_carried_api_catalog_to_be_the_one_in_use(self):
        payload = self.carry_catalog()
        digest = hashlib.sha256(payload).hexdigest()
        carried = str(self.root / 'releases' / self.release_id / 'bootstrap/api-catalog.json')
        self.assertEqual(self.assert_php_preflight({'auth-manager.api_catalog': {'apis': {}, 'file': carried}}, expected_success=True), '')
        # A later rebuild would read the other file, so the same content is not enough.
        external = self.root / 'shared/api-catalog.json'
        external.write_bytes(payload)
        # Then an inline catalog, none, and a provider release from before it looked for one.
        for catalog in ({'apis': {}, 'sha256': digest, 'file': str(external)}, {'apis': {}, 'sha256': digest, 'file': None}, {'apis': {}}, None):
            with self.subTest(catalog=catalog):
                reason = self.assert_php_preflight({'auth-manager.api_catalog': catalog}, expected_success=False)
                self.assertIn('carries an API catalog that its provider does not use', reason)
                self.assertNotIn(str(self.root), reason)

    def test_private_worker_umask_keeps_public_assets_readable_without_exposing_secrets(self):
        secret = self.root / 'shared/.env'
        secret.chmod(0o600)
        key = self.root / 'shared/storage/app/private/oauth/oauth-private.key'
        key.chmod(0o600)
        previous_mask = MODULE.os.umask(0o077)
        try:
            with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'):
                self.deploy()
        finally:
            MODULE.os.umask(previous_mask)
        candidate = (self.root / 'current').resolve()
        for directory in (candidate, candidate / 'public', candidate / 'public/branding'):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
        for asset in (candidate / 'public').rglob('*'):
            if asset.is_file():
                self.assertEqual(asset.stat().st_mode & 0o777, 0o644)
        self.assertEqual(secret.stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_activation_starts_and_checks_provisioned_queue_unit(self):
        with patch.object(MODULE, 'run') as run, patch.object(MODULE, 'health'):
            self.deploy()
        commands = [call.args for call in run.call_args_list]
        self.assertEqual(commands[-2:], [
            ('sudo', '-n', '/usr/bin/systemctl', 'restart', 'auth-manager-queue.service'),
            ('sudo', '-n', '/usr/bin/systemctl', 'is-active', '--quiet', 'auth-manager-queue.service'),
        ])

    def test_inactive_queue_rolls_back_and_restarts_previous_release(self):
        checked = []
        def runner(*args, cwd=None):
            if 'is-active' in args:
                checked.append((self.root / 'current').resolve())
                if len(checked) == 1:
                    raise subprocess.CalledProcessError(3, 'synthetic inactive queue')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health'):
            with self.assertRaises(subprocess.CalledProcessError):
                self.deploy()
        self.assertEqual(checked, [self.root / 'releases' / self.release_id, self.previous])
        self.assertEqual((self.root / 'current').resolve(), self.previous)

    def test_private_release_ancestors_fail_before_activation(self):
        for ancestor in (self.root, self.root / 'releases'):
            with self.subTest(ancestor=ancestor.name):
                ancestor.chmod(0o700)
                try:
                    with patch.object(MODULE, 'run') as run:
                        with self.assertRaisesRegex(RuntimeError, 'traversal'):
                            self.deploy()
                    run.assert_not_called()
                finally:
                    ancestor.chmod(0o755)

    def test_nested_storage_alias_cannot_cross_application_boundary(self):
        outside = self.root / 'other-storage'
        outside.mkdir()
        (self.root / 'shared/storage/framework').symlink_to(outside)
        with patch.object(MODULE, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'aliases'):
                self.deploy()
        run.assert_not_called()
        self.assertEqual(list(outside.iterdir()), [])

    def test_definitive_spawn_failure_is_terminal(self):
        with patch.object(MODULE.subprocess, 'run', side_effect=FileNotFoundError('synthetic missing launcher')):
            with self.assertRaises(FileNotFoundError):
                self.invoke(MODULE.launch_worker)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_same_revision_old_release_is_not_healthy(self):
        with patch.object(MODULE, 'run'), patch.object(MODULE.subprocess, 'check_output', side_effect=[self.sha, self.sha + '-122-1']):
            with self.assertRaisesRegex(RuntimeError, 'release ID'):
                MODULE.health(self.url, self.sha, self.release_id)

    def test_second_termination_cannot_skip_pointer_rollback(self):
        ignored = False
        stops = 0
        original = MODULE.point_current
        def handler(signum, action):
            nonlocal ignored, stops
            if signum == MODULE.signal.SIGTERM and action == MODULE.signal.SIG_IGN:
                stops += 1
                if stops == 1:
                    raise InterruptedError('synthetic repeated stop before ignore')
                ignored = True
        def point(root, target):
            if target == self.previous and not ignored:
                raise InterruptedError('synthetic repeated stop during rollback')
            original(root, target)
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=[RuntimeError('unhealthy'), None]), patch.object(MODULE.signal, 'signal', handler), patch.object(MODULE, 'point_current', point):
            with self.assertRaisesRegex(RuntimeError, 'unhealthy'):
                self.invoke(MODULE.worker)
        self.assertTrue(ignored)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_migration_failure_keeps_previous_release_serving(self):
        def runner(*args, cwd=None):
            if 'migrate' in args:
                raise subprocess.CalledProcessError(1, 'synthetic migration failure')
        with patch.object(MODULE, 'run', runner), patch.object(MODULE, 'health') as health:
            with self.assertRaises(subprocess.CalledProcessError):
                self.deploy()
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        health.assert_not_called()

    def test_failed_candidate_health_rolls_back_and_verifies_previous(self):
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=[RuntimeError('unhealthy'), None]) as health:
            with self.assertRaisesRegex(RuntimeError, 'unhealthy'):
                self.deploy()
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(health.call_args_list[1].args, (self.url, self.old_sha, self.previous.name))

    def test_failed_first_release_removes_public_pointer(self):
        (self.root / 'current').unlink()
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=RuntimeError('unhealthy')):
            with self.assertRaises(RuntimeError):
                self.deploy()
        self.assertFalse((self.root / 'current').is_symlink())

    def test_wrong_instance_marker_cannot_run_migrations(self):
        (self.root / '.identity-instance').write_text('prod https://other.example.test')
        with patch.object(MODULE, 'run') as run:
            with self.assertRaises(RuntimeError):
                self.deploy()
        run.assert_not_called()

    def test_missing_keys_cannot_run_migrations(self):
        (self.root / 'shared/storage/app/private/oauth/oauth-private.key').unlink()
        with patch.object(MODULE, 'run') as run:
            with self.assertRaises(RuntimeError):
                self.deploy()
        run.assert_not_called()

    def test_changed_archive_with_matching_markers_is_refused_before_extraction(self):
        approved = self.digest(self.release_id)
        with self.archive.open('ab') as output:
            output.write(bytes(128))
        with patch.object(MODULE, 'run') as run, patch.object(MODULE.tarfile, 'open') as unpack:
            with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
                MODULE.deploy(self.root, 'staging', self.release_id, self.sha, self.url,
                              'auth_manager_staging', self.engine_sha, approved,
                              sign_in_approval=f'{MODULE.SIGN_IN_FLOOR}:{self.sha}:{self.old_sha}')
            unpack.assert_not_called()
            run.assert_not_called()
        self.assertFalse((self.root / 'releases' / self.release_id).exists())
        self.assertEqual((self.root / 'current').resolve(), self.previous)

    def test_invalid_archive_digest_never_queues_a_worker(self):
        for digest in [None, '', 'a' * 63, 'z' * 64]:
            with self.subTest(digest=digest), patch.object(MODULE.subprocess, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'Invalid archive digest'):
                    MODULE.launch_worker(self.root, 'staging', self.release_id, self.sha, self.url,
                                         'auth_manager_staging', self.engine_sha, digest)
                run.assert_not_called()
                self.assertFalse(MODULE.status_path(self.root, self.release_id).exists())

    def test_release_limits_leave_no_partial_candidate(self):
        for limit, value in (
            ('MAX_ARCHIVE_BYTES', self.archive.stat().st_size - 1),
            ('MAX_RELEASE_BYTES', 41),
            ('MAX_FILE_BYTES', 40),
            ('MAX_ENTRIES', 3),
            ('MAX_PATH_BYTES', 12),
            ('MAX_EXPANSION', 0),
            ('RESERVE_BYTES', 1 << 60),
        ):
            with self.subTest(limit=limit), patch.object(MODULE, limit, value), patch.object(MODULE, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'archive|Insufficient space'):
                    self.deploy()
                run.assert_not_called()
                self.assertFalse((self.root / 'releases' / self.release_id).exists())
                self.assertEqual((self.root / 'current').resolve(), self.previous)

    def test_rejects_archive_traversal_before_running_code(self):
        with tarfile.open(self.archive, 'w:gz') as bundle:
            entry = tarfile.TarInfo('../escaped')
            entry.size = 0
            bundle.addfile(entry, io.BytesIO())
        with patch.object(MODULE, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'Unsafe archive'):
                self.deploy()
        run.assert_not_called()
        self.assertFalse((self.root / 'releases/escaped').exists())

    def test_failed_configuration_validation_does_not_switch(self):
        with patch.object(MODULE, 'run', side_effect=subprocess.CalledProcessError(1, 'synthetic invalid configuration')):
            with self.assertRaises(subprocess.CalledProcessError):
                self.deploy()
        self.assertEqual((self.root / 'current').resolve(), self.previous)

    def test_keys_cannot_alias_another_instance(self):
        key = self.root / 'shared/storage/app/private/oauth/oauth-private.key'
        key.unlink()
        outside = self.root.parent / 'another-instance-key'
        outside.write_text('synthetic-key')
        key.symlink_to(outside)
        with patch.object(MODULE, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'isolated signing keys'):
                self.deploy()
        run.assert_not_called()

    def test_php_preflight_rejects_url_shared_cache_profile_and_cookie_overrides(self):
        for override in ({'database.connections.mysql': {'database': 'auth_manager_staging', 'username': 'auth_manager_staging', 'host': '127.0.0.1', 'port': 3306, 'unix_socket': None, 'url': 'mysql://other.example.test/shared'}}, {'database.connections.mysql': {'database': 'auth_manager_staging', 'username': 'auth_manager_staging', 'host': 'other.example.test', 'port': 3306, 'unix_socket': None, 'url': None}}, {'cache.default': 'redis'}, {'session.connection': 'shared'}, {'auth-manager.profile': 'resource'}, {'session.secure': False}, {'session.http_only': False}):
            with self.subTest(override=override):
                self.assert_php_preflight(override, expected_success=False)

    def test_php_preflight_rejects_unbranded_or_cross_origin_branding(self):
        for overrides in ({'branding.enabled': False}, {'app.name': 'Other'}, {'branding.logo_light': 'https://example.test/logo.svg'}):
            self.assert_php_preflight(overrides, expected_success=False)

    def test_php_preflight_accepts_the_legacy_profile_name_from_a_pre_rename_release(self):
        # The policy says `bherila` (normalized to `identity`); an older application still boots `bherila`.
        self.assert_php_preflight({'auth-manager.profile': 'bherila'}, expected_success=True)

    def test_php_preflight_accepts_isolated_database_configuration(self):
        self.assert_php_preflight({}, expected_success=True)

    def test_php_preflight_compares_the_endpoint_as_laravel_configures_it(self):
        # A stock config reads DB_PORT through env() as a string and an unset DB_SOCKET as ''.
        endpoint = {'database': 'auth_manager_staging', 'username': 'auth_manager_staging', 'host': '127.0.0.1', 'url': None}
        for port, socket in (('3306', ''), (3306, ''), ('3306', None)):
            with self.subTest(port=port, socket=socket):
                self.assert_php_preflight({'database.connections.mysql': {**endpoint, 'port': port, 'unix_socket': socket}}, expected_success=True)
        for port, socket in (('3307', ''), ('03306', ''), ('3306 ', ''), ('', ''), (None, ''), ('3306', '/run/other.sock')):
            with self.subTest(port=port, socket=socket):
                self.assert_php_preflight({'database.connections.mysql': {**endpoint, 'port': port, 'unix_socket': socket}}, expected_success=False)

    def assert_php_preflight(self, overrides, expected_success, guarded=False):
        configuration = {
            'app.name': 'Example Identity', 'branding.enabled': True,
            'branding.logo_light': '/branding/logo-light.svg', 'branding.logo_dark': '/branding/logo-dark.svg',
            'branding.favicon': '/branding/favicon.ico', 'branding.stylesheet': '/branding/theme.css',
            'database.default': 'mysql',
            'database.connections.mysql': {'database': 'auth_manager_staging', 'username': 'auth_manager_staging', 'host': '127.0.0.1', 'port': 3306, 'unix_socket': None, 'url': None},
            'app.url': self.url, 'app.env': 'staging', 'app.debug': False, 'app.key': 'synthetic-key',
            'auth-manager.profile': 'identity',
            'session.driver': 'database', 'session.connection': None,
            'session.domain': None, 'session.cookie': 'auth_manager_staging_session',
            'session.secure': True, 'session.http_only': True,
            'cache.default': 'database', 'cache.stores.database.connection': None,
            'queue.default': 'database', 'queue.connections.database.connection': None,
        }
        configuration.update(overrides)
        encoded = base64.b64encode(json.dumps(configuration).encode()).decode()
        captured = []
        # Capture the actual inline PHP contract without activating or migrating.
        def capture(*args, cwd=None):
            if args[1] == '-r':
                captured.extend(args)
                raise RuntimeError('captured')
        release = self.root / 'releases' / self.release_id
        if release.exists():
            import shutil
            shutil.rmtree(release)
        with patch.object(MODULE, 'run', capture):
            with self.assertRaisesRegex(RuntimeError, 'captured'):
                self.deploy(require_safe_rollback=guarded)
        (release / 'vendor').mkdir()
        (release / 'bootstrap').mkdir(exist_ok=True)
        (release / 'vendor/autoload.php').write_text("<?php function config($key, $default = null) { $data = json_decode(base64_decode('" + encoded + "'), true); return array_key_exists($key, $data) ? $data[$key] : $default; }")
        (release / 'bootstrap/app.php').write_text("<?php return new class { function isDownForMaintenance() { return config('synthetic.maintenance', false); } function make($contract) { return new class { function bootstrap() {} }; } };")
        result = subprocess.run(captured, cwd=release, capture_output=True)
        self.assertEqual(result.returncode == 0, expected_success, result.stderr.decode())
        return result.stderr.decode()

    def test_concurrent_deploy_cannot_enter_activation(self):
        with (self.root / '.deploy.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(MODULE, 'run') as run:
                with self.assertRaises(BlockingIOError):
                    self.deploy()
            run.assert_not_called()

    def test_archive_symlink_cannot_escape_candidate(self):
        with tarfile.open(self.archive, 'w:gz') as bundle:
            entry = tarfile.TarInfo('escape')
            entry.type = tarfile.SYMTYPE
            entry.linkname = '/etc'
            bundle.addfile(entry)
        with patch.object(MODULE, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'Unsafe archive'):
                self.deploy()
        run.assert_not_called()

    def test_activation_launch_uses_persistent_systemd_unit_and_reserves_release(self):
        with patch.object(MODULE.subprocess, 'run') as launch:
            self.invoke(MODULE.launch_worker)
        command = launch.call_args.args[0]
        self.assertEqual(command[:4], ['systemd-run', '--user', '--quiet', '--collect'])
        self.assertIn('--property=RuntimeMaxSec=900', command)
        self.assertIn('--property=TimeoutStopSec=900', command)
        self.assertIn('worker', command)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'queued')
        with patch.object(MODULE.subprocess, 'run') as duplicate:
            with self.assertRaises(FileExistsError):
                self.invoke(MODULE.launch_worker)
        duplicate.assert_not_called()
        status = MODULE.status_path(self.root, self.release_id)
        self.assertEqual(json.loads(status.read_text())['state'], 'queued')
        with self.assertRaises(FileExistsError):
            MODULE.reserve_status(self.root, self.release_id, self.sha, self.engine_sha)

    def test_status_sync_failure_releases_only_the_new_reservation(self):
        with patch.object(MODULE, 'fsync_directory', side_effect=OSError('synthetic sync failure')):
            with self.assertRaises(OSError):
                MODULE.reserve_status(self.root, self.release_id, self.sha, self.engine_sha)
        self.assertFalse(MODULE.status_path(self.root, self.release_id).exists())

    def test_worker_persists_health_verified_success_after_launcher_is_gone(self):
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'), patch.object(MODULE.signal, 'signal'):
            self.invoke(MODULE.worker)
        status = json.loads(MODULE.status_path(self.root, self.release_id).read_text())
        self.assertEqual(status, {'contract_version': 3, 'state': 'succeeded', 'revision': self.sha, 'engine_revision': self.engine_sha, 'release_id': self.release_id})
        self.assertEqual((self.root / 'current').resolve().name, self.release_id)

    def test_interrupted_worker_rolls_back_and_persists_failure(self):
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=[InterruptedError('synthetic service stop'), None]), patch.object(MODULE.signal, 'signal'):
            with self.assertRaises(InterruptedError):
                self.invoke(MODULE.worker)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_ambiguous_systemd_launch_failure_preserves_reserved_status(self):
        with patch.object(MODULE.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'systemd-run')):
            with self.assertRaises(subprocess.CalledProcessError):
                self.invoke(MODULE.launch_worker)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'queued')

    def test_success_status_write_failure_rolls_back_before_failure_is_recorded(self):
        original = MODULE.write_status
        def status(root, release_id, sha, state, engine_sha):
            if state == 'succeeded':
                raise OSError('synthetic status filesystem failure')
            original(root, release_id, sha, state, engine_sha)
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'), patch.object(MODULE.signal, 'signal'), patch.object(MODULE, 'write_status', status):
            with self.assertRaises(OSError):
                self.invoke(MODULE.worker)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_termination_is_deferred_until_success_status_is_durable(self):
        events = []
        original = MODULE.write_status
        def status(root, release_id, sha, state, engine_sha):
            original(root, release_id, sha, state, engine_sha)
            events.append(('status', state))
        def handler(signum, action):
            if signum == MODULE.signal.SIGTERM and action == MODULE.signal.SIG_IGN:
                events.append(('ignore', signum))
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'), patch.object(MODULE.signal, 'signal', handler), patch.object(MODULE, 'write_status', status):
            self.invoke(MODULE.worker)
        self.assertLess(events.index(('ignore', MODULE.signal.SIGTERM)), events.index(('status', 'succeeded')))
        self.assertEqual(events[-1], ('status', 'succeeded'))

    def test_interruption_after_running_transition_persists_failure_without_activation(self):
        original = MODULE.write_status
        def status(root, release_id, sha, state, engine_sha):
            original(root, release_id, sha, state, engine_sha)
            if state == 'running':
                raise InterruptedError('synthetic stop immediately after startup transition')
        with patch.object(MODULE, 'run') as run, patch.object(MODULE.signal, 'signal'), patch.object(MODULE, 'write_status', status):
            with self.assertRaises(InterruptedError):
                self.invoke(MODULE.worker)
        run.assert_not_called()
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_worker_validation_failure_replaces_existing_queue_reservation(self):
        for failure in (RuntimeError, InterruptedError):
            with self.subTest(failure=failure.__name__):
                MODULE.write_status(self.root, self.release_id, self.sha, 'queued', self.engine_sha)
                with patch.object(MODULE, 'validate_target', side_effect=failure('synthetic validation failure')), patch.object(MODULE.signal, 'signal'), patch.object(MODULE, 'deploy') as deploy:
                    with self.assertRaises(failure):
                        self.invoke(MODULE.worker)
                deploy.assert_not_called()
                self.assertEqual((self.root / 'current').resolve(), self.previous)
                self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_launcher_timeout_cannot_overwrite_a_worker_committed_result(self):
        def manager(*args, **kwargs):
            MODULE.write_status(self.root, self.release_id, self.sha, 'succeeded', self.engine_sha)
            raise subprocess.TimeoutExpired('systemd-run', 30)
        with patch.object(MODULE.subprocess, 'run', manager):
            with self.assertRaises(subprocess.TimeoutExpired):
                self.invoke(MODULE.launch_worker)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'succeeded')

    def test_signal_finalization_failure_cannot_preserve_success_after_rollback(self):
        for failure in (OSError, ValueError):
            with self.subTest(failure=failure):
                if (self.root / 'releases' / self.release_id).exists():
                    shutil.rmtree(self.root / 'releases' / self.release_id)
                def handler(signum, action):
                    if signum == MODULE.signal.SIGTERM and action == MODULE.signal.SIG_IGN:
                        raise failure('synthetic signal finalization failure')
                with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'), patch.object(MODULE.signal, 'signal', handler):
                    with self.assertRaises(failure):
                        self.invoke(MODULE.worker)
                self.assertEqual((self.root / 'current').resolve(), self.previous)
                self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_success_is_never_visible_before_signal_setup_can_fail(self):
        states = []
        original = MODULE.write_status
        def status(*args):
            original(*args)
            states.append(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'])
        def handler(signum, action):
            if signum == MODULE.signal.SIGTERM and action == MODULE.signal.SIG_IGN:
                raise OSError('synthetic signal setup failure')
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'), patch.object(MODULE.signal, 'signal', handler), patch.object(MODULE, 'write_status', status):
            with self.assertRaises(OSError):
                self.invoke(MODULE.worker)
        self.assertEqual(states, ['running', 'failed'])

    def test_repeated_termination_during_failure_publication_still_records_failure(self):
        # First stop interrupts activation; a second stop lands while the failure handler runs.
        events = []
        original = MODULE.write_status
        def status(root, release_id, sha, state, engine_sha):
            if state == 'failed' and ('interrupted', 'failed') not in events:
                events.append(('interrupted', 'failed'))
                raise InterruptedError('synthetic second service stop during failure publication')
            original(root, release_id, sha, state, engine_sha)
            events.append(('status', state))
        def handler(signum, action):
            if signum == MODULE.signal.SIGTERM and action == MODULE.signal.SIG_IGN:
                events.append(('ignore', signum))
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=[InterruptedError('synthetic service stop'), None]), patch.object(MODULE.signal, 'signal', handler), patch.object(MODULE, 'write_status', status):
            with self.assertRaises(InterruptedError):
                self.invoke(MODULE.worker)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')
        self.assertLess(events.index(('ignore', MODULE.signal.SIGTERM)), events.index(('interrupted', 'failed')))
        self.assertEqual(events[-1], ('status', 'failed'))

    def test_failure_is_recorded_even_when_signal_disposition_cannot_change(self):
        def handler(signum, action):
            if signum == MODULE.signal.SIGTERM and action == MODULE.signal.SIG_IGN:
                raise OSError('synthetic signal disposition failure')
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health', side_effect=[RuntimeError('synthetic unhealthy candidate'), None]), patch.object(MODULE.signal, 'signal', handler):
            with self.assertRaises(RuntimeError):
                self.invoke(MODULE.worker)
        self.assertEqual((self.root / 'current').resolve(), self.previous)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'failed')

    def test_public_revision_mismatch_is_unhealthy(self):
        with patch.object(MODULE, 'run'), patch.object(MODULE.subprocess, 'check_output', return_value='wrong-sha'):
            with self.assertRaisesRegex(RuntimeError, 'revision'):
                MODULE.health(self.url, self.sha, self.release_id)


    def test_policy_mismatch_prevents_commands_and_public_switch(self):
        for field, value in (('environment', 'prod'), ('url', 'https://other.example.test'),
                             ('database', 'auth_manager_other'), ('contract_version', 2)):
            with self.subTest(field=field):
                self.policy_path.write_text(json.dumps({**self.policy, field: value}))
                with patch.object(MODULE, 'run') as run:
                    with self.assertRaises(RuntimeError):
                        self.deploy()
                run.assert_not_called()
                self.assertEqual(self.previous, (self.root / 'current').resolve())

    def test_missing_aliased_oversized_and_writable_policy_are_rejected(self):
        self.policy_path.unlink()
        with self.assertRaises(RuntimeError):
            self.deploy()
        outside = self.root.parent / 'policy.json'
        outside.write_text(json.dumps(self.policy))
        self.policy_path.symlink_to(outside)
        with self.assertRaises(RuntimeError):
            self.deploy()
        self.policy_path.unlink()
        self.policy_path.write_text(' ' * 16385)
        with self.assertRaises(RuntimeError):
            self.deploy()
        self.policy_path.write_text(json.dumps(self.policy))
        self.policy_path.chmod(0o666)
        with self.assertRaises(RuntimeError):
            self.deploy()

    def test_unknown_duplicate_and_unsafe_policy_fields_fail_closed(self):
        values = [{**self.policy, 'unexpected': True},
                  {**self.policy, 'contract_version': True},
                  {**self.policy, 'database_user': 'shared_application'},
                  {**self.policy, 'profile': 'other'},
                  {**self.policy, 'branding': {'enabled': 'false'}},
                  {**self.policy, 'branding': {**self.policy['branding'], 'stylesheet': 'https://assets.example.test/theme.css'}},
                  {**self.policy, 'branding': {**self.policy['branding'], 'logo_light': '/branding/../other.svg'}}]
        for value in values:
            with self.subTest(value=value):
                self.policy_path.write_text(json.dumps(value))
                with self.assertRaises(RuntimeError):
                    self.deploy()
        self.policy_path.write_text(json.dumps(self.policy).replace('"contract_version": 3', '"contract_version": 3, "contract_version": 3'))
        with self.assertRaises(ValueError):
            self.deploy()

    def test_policy_checks_exact_database_principal_and_application_name(self):
        for override in ({'app.name': 'Different Identity'},
                         {'database.connections.mysql': {'database': 'auth_manager_staging', 'username': 'auth_manager_other', 'host': '127.0.0.1', 'port': 3306, 'unix_socket': None, 'url': None}}):
            self.assert_php_preflight(override, expected_success=False)

    def test_stock_branding_keeps_bundled_styles_without_requiring_custom_assets(self):
        self.policy['branding'] = {'enabled': False}
        self.policy_path.write_text(json.dumps(self.policy))
        with tarfile.open(self.archive, 'w:gz') as bundle:
            for name, payload in (('public/deployment-revision.txt', self.sha.encode()),
                                  ('public/deployment-release.txt', self.release_id.encode()),
                                  ('public/build/default.css', b':root {color:black} .dark {color:white}')):
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                bundle.addfile(member, io.BytesIO(payload))
        self.assert_php_preflight({'branding.enabled': False}, expected_success=True)
        shutil.rmtree(self.root / 'releases' / self.release_id)
        with patch.object(MODULE, 'run'), patch.object(MODULE, 'health'):
            self.deploy()
        self.assertFalse((self.root / 'current/public/branding').exists())
        self.assertEqual(b':root {color:black} .dark {color:white}', (self.root / 'current/public/build/default.css').read_bytes())

    def test_engine_and_application_pins_travel_independently_to_worker_and_status(self):
        with patch.object(MODULE.subprocess, 'run') as run:
            self.invoke(MODULE.launch_worker)
        command = run.call_args.args[0]
        self.assertIn(str(self.engine_path), command)
        self.assertEqual(self.sha, command[command.index('--app-sha') + 1])
        self.assertEqual(self.engine_sha, command[command.index('--engine-sha') + 1])
        self.assertEqual(self.digest(self.release_id), command[command.index('--archive-sha256') + 1])
        status = json.loads(MODULE.status_path(self.root, self.release_id).read_text())
        self.assertEqual(self.sha, status['revision'])
        self.assertEqual(self.engine_sha, status['engine_revision'])
        self.assertEqual(3, status['contract_version'])

    def test_status_publication_uses_a_secure_unique_temporary(self):
        fixed_temporary = MODULE.status_path(self.root, self.release_id).with_suffix('.tmp')
        outside = self.root.parent / 'outside-status'
        outside.write_text('unchanged')
        fixed_temporary.symlink_to(outside)
        MODULE.write_status(self.root, self.release_id, self.sha, 'succeeded', self.engine_sha)
        self.assertEqual(outside.read_text(), 'unchanged')
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'succeeded')

    def test_failed_status_reservation_leaves_no_stale_lockout(self):
        with patch.object(MODULE.json, 'dump', side_effect=OSError('synthetic status write failure')):
            with self.assertRaises(OSError):
                MODULE.reserve_status(self.root, self.release_id, self.sha, self.engine_sha)
        self.assertFalse(MODULE.status_path(self.root, self.release_id).exists())
        MODULE.reserve_status(self.root, self.release_id, self.sha, self.engine_sha)
        self.assertEqual(json.loads(MODULE.status_path(self.root, self.release_id).read_text())['state'], 'queued')

    def test_worker_uses_one_validated_policy_snapshot(self):
        with patch.object(MODULE, 'load_policy', wraps=MODULE.load_policy) as load, patch.object(MODULE, 'run'), patch.object(MODULE, 'health'), patch.object(MODULE.signal, 'signal'):
            self.invoke(MODULE.worker)
        load.assert_called_once_with(self.root)

    def test_wrong_mutable_or_aliased_engine_never_starts_or_reserves_status(self):
        for engine_sha in ('bad-revision', 'd' * 40):
            with patch.object(MODULE.subprocess, 'run') as run:
                with self.assertRaises(RuntimeError):
                    MODULE.launch_worker(self.root, 'staging', self.release_id, self.sha, self.url, 'auth_manager_staging', engine_sha, self.digest(self.release_id),
                                         sign_in_approval=f'{MODULE.SIGN_IN_FLOOR}:{self.sha}')
            run.assert_not_called()
        self.engine_path.chmod(0o600)
        with self.assertRaises(RuntimeError):
            self.invoke(MODULE.launch_worker)
        self.engine_path.unlink()
        self.engine_path.symlink_to(self.policy_path)
        with self.assertRaises(RuntimeError):
            self.invoke(MODULE.launch_worker)
        self.assertFalse(MODULE.status_path(self.root, self.release_id).exists())

    def test_invalid_worker_identity_cannot_publish_status_outside_incoming(self):
        with self.assertRaises(RuntimeError):
            MODULE.worker(self.root, 'staging', '../escaped', self.sha, self.url, 'auth_manager_staging', self.engine_sha, self.digest(self.release_id),
                                         sign_in_approval=f'{MODULE.SIGN_IN_FLOOR}:{self.sha}')
        self.assertFalse((self.root / 'escaped.status.json').exists())
        self.assertFalse(MODULE.status_path(self.root, self.release_id).exists())


if __name__ == '__main__':
    unittest.main()
