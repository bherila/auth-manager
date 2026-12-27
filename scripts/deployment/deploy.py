#!/usr/bin/env python3
"""Activate a prebuilt identity release; runtime state is provisioned separately."""
import argparse
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import signal
import stat
import tarfile
import tempfile
from urllib.parse import urlsplit



# The activation engine is distributed as a single file. Keep the limits here
# so they are controlled by the operator's engine pin, never by the bundle.
MAX_ARCHIVE_BYTES = 256 << 20
MAX_RELEASE_BYTES = 1 << 30
MAX_FILE_BYTES = 128 << 20
MAX_ENTRIES = 100_000
MAX_PATH_BYTES = 1024
MAX_EXPANSION = 200
RESERVE_BYTES = 512 << 20


class ReleaseStream:
    """Count all decompressed bytes, including padding and extension records."""

    def __init__(self, stream, budget):
        self.stream = stream
        self.remaining = budget

    def read(self, size):
        data = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise RuntimeError('Release archive stream limit exceeded')
        return data


class ReleaseMember(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        member = super().frombuf(buf, encoding, errors)
        # tarfile consumes extension records before yielding the next entry.
        # Bound those allocations too, including GNU long names.
        if member.type in (tarfile.GNUTYPE_LONGNAME, tarfile.XHDTYPE, tarfile.XGLTYPE):
            if not 0 <= member.size <= 16_384:
                raise RuntimeError('Unsafe archive metadata')
        elif member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
            raise RuntimeError('Unsafe archive member')
        return member


def validate_digest(digest):
    if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
        raise RuntimeError('Invalid archive digest')


def extract_release(archive, candidate, archive_sha256):
    validate_digest(archive_sha256)
    # Only unpack the private copy we hashed, even if the upload changes in place.
    with tempfile.TemporaryFile(dir=candidate) as source:
        digest = hashlib.sha256()
        with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
            info = os.fstat(incoming.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE_BYTES:
                raise RuntimeError('Release archive size limit exceeded')
            if shutil.disk_usage(candidate).free < RESERVE_BYTES + info.st_size:
                raise RuntimeError('Insufficient space for release')
            while chunk := incoming.read(1 << 20):
                if source.tell() + len(chunk) > info.st_size:
                    raise RuntimeError('Release archive size changed')
                digest.update(chunk)
                source.write(chunk)
        if source.tell() != info.st_size or digest.hexdigest() != archive_sha256:
            raise RuntimeError('Release archive digest mismatch')
        source.seek(0)
        unpack_release(source, candidate, info.st_size)


def unpack_release(source, candidate, size):
    with gzip.GzipFile(fileobj=source, mode='rb') as decoded:
        budget = min(MAX_RELEASE_BYTES, size * MAX_EXPANSION)
        paths = set()
        # Allow room for tar headers and block padding even on small bundles.
        stream = ReleaseStream(decoded, budget + (128 << 20))
        with tarfile.open(fileobj=stream, mode='r|', tarinfo=ReleaseMember) as bundle:
            for count, member in enumerate(bundle, 1):
                path = Path(member.name)
                if (path.is_absolute() or '..' in path.parts or len(path.parts) > 64
                        or len(os.fsencode(member.name)) > MAX_PATH_BYTES
                        or member.issparse() or not (member.isfile() or member.isdir())
                        or not 0 <= member.size <= MAX_FILE_BYTES or (member.isdir() and member.size)):
                    raise RuntimeError('Unsafe archive member')
                paths.add(path)
                paths.update(path.parents)
                budget -= member.size
                if count > MAX_ENTRIES or len(paths) > MAX_ENTRIES or budget < 0:
                    raise RuntimeError('Release archive expansion limit exceeded')
                if shutil.disk_usage(candidate).free < RESERVE_BYTES + member.size:
                    raise RuntimeError('Insufficient space for release')
                destination = candidate / path
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                with bundle.extractfile(member) as contents, destination.open('xb') as output:
                    shutil.copyfileobj(contents, output)
                destination.chmod(0o700 if member.mode & 0o111 else 0o600)


def validate_location(root, release_id, sha, engine_sha):
    root = Path(root)
    if (not isinstance(sha, str) or not re.fullmatch(r'[a-f0-9]{40}', sha)
            or not isinstance(engine_sha, str) or not re.fullmatch(r'[a-f0-9]{40}', engine_sha)
            or not isinstance(release_id, str) or not re.fullmatch(re.escape(sha) + r'-[0-9]+-[0-9]+', release_id)
            or not root.is_absolute() or root.resolve() != root
            or not re.fullmatch(r'auth-manager-(staging|prod)', root.name)):
        raise RuntimeError('Invalid release or engine identity')
    incoming = root / 'incoming'
    if not incoming.is_dir() or incoming.resolve() != incoming:
        raise RuntimeError('Incoming directory must be provisioned without aliases')
    return root


def validate_engine(root, release_id, engine_sha):
    expected = root / 'incoming' / (release_id + '.engine-' + engine_sha + '.py')
    actual = Path(__file__).absolute()
    if (actual != expected or actual.resolve() != actual or not actual.is_file()
            or actual.stat().st_mode & 0o222):
        raise RuntimeError('Activation requires its read-only per-release engine copy')
    return actual


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate deployment policy field')
        result[key] = value
    return result


def load_policy(root):
    path = root / '.deployment-policy.json'
    if (not path.is_file() or path.resolve() != path or path.stat().st_mode & 0o022
            or path.stat().st_uid == os.geteuid()):
        raise RuntimeError('A protected server-owned deployment policy is required')
    with path.open('rb') as handle:
        content = handle.read(16385)
    if len(content) > 16384:
        raise RuntimeError('Deployment policy exceeds the supported size')
    policy = json.loads(content.decode('utf-8'), object_pairs_hook=unique_object)
    fields = {'contract_version', 'environment', 'url', 'database', 'database_user', 'database_host', 'database_port', 'database_socket', 'application_name', 'profile', 'branding'}
    if (not isinstance(policy, dict) or set(policy) != fields
            or type(policy['contract_version']) is not int or policy['contract_version'] != 3
            or policy['environment'] not in ('staging', 'prod')
            or not isinstance(policy['url'], str) or not re.fullmatch(r'https://[A-Za-z0-9.-]+', policy['url'])
            or any(not isinstance(policy[key], str) or not re.fullmatch(r'auth_manager_[A-Za-z0-9_]+', policy[key]) for key in ('database', 'database_user'))
            or not isinstance(policy['database_host'], str) or not policy['database_host']
            or type(policy['database_port']) is not int or not 1 <= policy['database_port'] <= 65535
            or policy['database_socket'] is not None and (not isinstance(policy['database_socket'], str) or not policy['database_socket'].startswith('/'))
            or not isinstance(policy['application_name'], str) or not policy['application_name'].strip()
            or len(policy['application_name']) > 100 or re.search(r'[\x00-\x1f\x7f]', policy['application_name'])
            or policy['profile'] not in ('identity', 'bherila', 'resource')):
        raise RuntimeError('Invalid deployment policy')
    if policy['profile'] == 'bherila':
        # Legacy alias of the default profile; the booted configuration reports `identity`.
        policy['profile'] = 'identity'
    branding = policy['branding']
    if not isinstance(branding, dict) or type(branding.get('enabled')) is not bool:
        raise RuntimeError('Deployment policy must explicitly select default or custom branding')
    extensions = {'logo_light': ('svg', 'png', 'webp', 'jpg', 'jpeg'),
                  'logo_dark': ('svg', 'png', 'webp', 'jpg', 'jpeg'),
                  'favicon': ('ico', 'svg', 'png'), 'stylesheet': ('css',)}
    if not branding['enabled']:
        if set(branding) != {'enabled'}:
            raise RuntimeError('Default branding must not specify custom assets')
    else:
        if set(branding) != {'enabled', *extensions}:
            raise RuntimeError('Custom branding requires the complete asset set')
        for key, allowed in extensions.items():
            asset = branding[key]
            if (not isinstance(asset, str) or not re.fullmatch(r'/branding/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\.[a-z]+', asset)
                    or asset.rsplit('.', 1)[-1] not in allowed):
                raise RuntimeError('Branding policy requires local asset paths')
    return policy


def status_record(release_id, sha, state, engine_sha):
    return {'contract_version': 3, 'state': state, 'revision': sha,
            'engine_revision': engine_sha, 'release_id': release_id}

def run(*args, cwd=None, stdout=subprocess.DEVNULL):
    subprocess.run(args, cwd=cwd, check=True, stdout=stdout, timeout=300)


def health(url, sha, release_id):
    run('curl', '--fail', '--silent', '--show-error', '--max-time', '15',
        '--retry', '4', '--retry-delay', '2', '--retry-all-errors',
        '--header', 'Cache-Control: no-cache', url + '/up')
    revision = subprocess.check_output([
        'curl', '--fail', '--silent', '--show-error', '--max-time', '15',
        '--header', 'Cache-Control: no-cache', url + '/deployment-revision.txt?revision=' + sha,
    ], text=True, timeout=30).strip()
    if revision != sha:
        raise RuntimeError('Public revision does not match the candidate release')
    deployed = subprocess.check_output([
        'curl', '--fail', '--silent', '--show-error', '--max-time', '15',
        '--header', 'Cache-Control: no-cache', url + '/deployment-release.txt?release=' + release_id,
    ], text=True, timeout=30).strip()
    if deployed != release_id:
        raise RuntimeError('Public release ID does not match the candidate release')


def point_current(root, target):
    temporary = root / '.current-next'
    if temporary.exists() or temporary.is_symlink():
        temporary.unlink()
    temporary.symlink_to(target)
    os.replace(temporary, root / 'current')


def validate_target(root, environment, release_id, sha, url, database, engine_sha):
    root = validate_location(root, release_id, sha, engine_sha)
    parsed = urlsplit(url)
    if (environment not in ('staging', 'prod')
            or not re.fullmatch(r'[a-f0-9]{40}', sha)
            or not re.fullmatch(re.escape(sha) + r'-[0-9]+-[0-9]+', release_id)
            or not re.fullmatch(r'auth_manager_[A-Za-z0-9_]+', database)
            or not root.is_absolute() or root.is_symlink()
            or root.name != 'auth-manager-' + environment
            or parsed.scheme != 'https' or not parsed.hostname
            or parsed.username or parsed.password or parsed.port
            or parsed.path or parsed.query or parsed.fragment
):
        raise RuntimeError('Invalid deployment configuration')
    if root.resolve() != root:
        raise RuntimeError('Deployment root must be canonical and must not traverse symlinks')
    if (root / '.identity-instance').read_text().strip() != environment + ' ' + url:
        raise RuntimeError('Provisioned instance marker does not match the target')
    incoming = root / 'incoming'
    if not incoming.is_dir() or incoming.resolve() != incoming:
        raise RuntimeError('Incoming directory must be provisioned without aliases')
    policy = load_policy(root)
    if any(policy[key] != value for key, value in (('environment', environment), ('url', url), ('database', database))):
        raise RuntimeError('Deployment policy does not match the requested target')
    return root, policy


# First published release with required address rules and application minimums
# at sign-in and refresh (v0.1.56). Never read this pin from the application.
SIGN_IN_FLOOR = '03b15f0e6362c2ec90449b256e847a513ac295b0'


def approve_sign_in(repository, sha, predecessors):
    """Run only in the trusted orchestrator, against verified provider history."""
    revisions = [sha, *predecessors]
    git = ['git', '--no-replace-objects', '-C', str(repository)]
    if subprocess.check_output([*git, 'rev-parse', '--is-shallow-repository']).strip() != b'false':
        raise RuntimeError('Sign-in approval requires full history')
    for revision in revisions:
        if (not re.fullmatch('[0-9a-f]{40}', revision)
                or subprocess.check_output([*git, 'cat-file', '-t', revision]).strip() != b'commit'
                or subprocess.run([*git, 'merge-base', '--is-ancestor', SIGN_IN_FLOOR, revision]).returncode != 0):
            raise RuntimeError('Revision does not meet the sign-in security floor')
    return ':'.join([SIGN_IN_FLOOR, *revisions])


def approved_predecessors(approval, sha):
    # Like the archive digest, this comes over the protected launch channel,
    # never from a marker supplied by the release. Fail closed on older pins.
    fields = approval.split(':') if isinstance(approval, str) else []
    if fields[:2] != [SIGN_IN_FLOOR, sha] or not all(re.fullmatch('[0-9a-f]{40}', field) for field in fields):
        raise RuntimeError('Missing or invalid sign-in approval for this candidate')
    return fields[2:]


def validate_rollback_guard(required, revisions):
    if type(required) is not bool or not isinstance(revisions, (list, tuple)):
        raise ValueError('Invalid safe rollback configuration')
    if any(not isinstance(value, str) or re.fullmatch(r'[a-f0-9]{40}', value) is None for value in revisions):
        raise ValueError('Approved rollback revisions must be full source commits')
    if revisions and not required:
        raise ValueError('Approved rollback revisions require the safe rollback guard')
    return tuple(dict.fromkeys(revisions))


def previous_source_is_approved(previous, revisions):
    if previous is None:
        return False
    marker = previous / 'public/deployment-revision.txt'
    try:
        if marker.is_symlink() or not marker.is_file() or marker.resolve() != marker:
            return False
        with marker.open('rb') as source:
            value = source.read(43)
        if re.fullmatch(rb'[a-f0-9]{40}(?:\r?\n)?', value) is None:
            return False
        sha = value.strip().decode('ascii')
        return sha in revisions and re.fullmatch(sha + r'-[0-9]+-[0-9]+', previous.name) is not None
    except (OSError, UnicodeError, RuntimeError):
        return False


def check_queue_stop_permission():
    # A controller must not assume restart permission permits guarded recovery.
    run('sudo', '-n', '-l', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')


def hold_in_maintenance(root, candidate):
    try:
        # Storage is shared by the candidate and previous code. This also covers
        # an opted-in migration/cache failure before the current pointer moves.
        run('php', 'artisan', 'down', '--retry=60', '--no-interaction', cwd=candidate)
    except BaseException:
        # If Laravel cannot enter maintenance, removing the active pointer must
        # prevent either unproven code or a broken candidate from being served.
        current = root / 'current'
        if current.is_symlink():
            current.unlink()
        raise
    finally:
        run('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')


def deploy(root, environment, release_id, sha, url, database, engine_sha, archive_sha256, on_success=None,
           require_safe_rollback=False, safe_rollback_revisions=(), sign_in_approval=None):
    safe_rollback_revisions = validate_rollback_guard(require_safe_rollback, safe_rollback_revisions)
    root = validate_location(root, release_id, sha, engine_sha)
    with (root / '.deploy.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root, policy = validate_target(root, environment, release_id, sha, url, database, engine_sha)
        activate(root, environment, release_id, sha, url, database, engine_sha, archive_sha256, policy, on_success,
                 require_safe_rollback, safe_rollback_revisions, sign_in_approval)


def activate(root, environment, release_id, sha, url, database, engine_sha, archive_sha256, policy, on_success=None,
             require_safe_rollback=False, safe_rollback_revisions=(), sign_in_approval=None):
    safe_rollback_revisions = validate_rollback_guard(require_safe_rollback, safe_rollback_revisions)
    approved = approved_predecessors(sign_in_approval, sha)
    if require_safe_rollback:
        approved = set(approved).intersection(safe_rollback_revisions)
    shared = root / 'shared'
    if not (shared / '.env').is_file() or (shared / '.env').is_symlink():
        raise RuntimeError('A server-owned environment file is required')
    storage = shared / 'storage'
    for key in ('oauth-private.key', 'oauth-public.key'):
        key_path = storage / 'app/private/oauth' / key
        if not key_path.is_file() or key_path.stat().st_size == 0 or key_path.resolve() != key_path:
            raise RuntimeError('Provisioned isolated signing keys are required')
    current = root / 'current'
    if current.exists() and not current.is_symlink():
        raise RuntimeError('Current must be an atomic release symlink')
    previous = current.resolve() if current.is_symlink() else None
    releases = root / 'releases'
    if releases.is_symlink() or shared.is_symlink() or storage.is_symlink():
        raise RuntimeError('Persistent directories must not alias another application')
    if previous is not None and (not previous.is_dir() or previous.parent != releases):
        raise RuntimeError('Previous release is outside this instance')
    # Never clear an operator's maintenance implicitly, or report a successful
    # retry while the instance remains unavailable after an unproven rollback.
    if not require_safe_rollback and (storage / 'framework/down').exists():
        raise RuntimeError('Maintenance is active. Recover with --require-safe-rollback.')
    if previous is not None and not require_safe_rollback and not previous_source_is_approved(previous, approved):
        raise RuntimeError('A sign-in compatible recovery release is required before activation')
    for ancestor in (releases, root, *root.parents):
        if not ancestor.is_dir() or not ancestor.stat().st_mode & 0o001:
            raise RuntimeError('Release ancestors require provisioned public traversal')
    for child in storage.rglob('*'):
        if child.is_symlink():
            raise RuntimeError('Persistent storage must not contain aliases')
    if require_safe_rollback:
        check_queue_stop_permission()
    candidate = releases / release_id
    candidate.mkdir(exist_ok=False)
    archive = root / 'incoming' / (release_id + '.tar.gz')
    try:
        extract_release(archive, candidate, archive_sha256)
    except BaseException:
        shutil.rmtree(candidate)
        raise
    if (candidate / 'bootstrap/cache/config.php').exists():
        raise RuntimeError('Bundle must not contain a prebuilt configuration cache')
    # The worker keeps runtime/status files private, but nginx runs as a separate
    # principal. Expose only traversal into this release and its public assets.
    candidate.chmod(0o755)
    public = candidate / 'public'
    public.chmod(0o755)
    for asset in public.rglob('*'):
        asset.chmod(0o755 if asset.is_dir() else 0o644)
    if (candidate / '.env').exists() or (candidate / 'storage').exists():
        raise RuntimeError('Bundle must not contain environment or persistent storage')
    (candidate / '.env').symlink_to(shared / '.env')
    (candidate / 'storage').symlink_to(storage)
    for path in ('framework/cache/data', 'framework/sessions', 'framework/views', 'logs'):
        (storage / path).mkdir(parents=True, exist_ok=True)
    if (candidate / 'public/deployment-revision.txt').read_text().strip() != sha:
        raise RuntimeError('Bundle revision does not match the reviewed commit')
    if (candidate / 'public/deployment-release.txt').read_text().strip() != release_id:
        raise RuntimeError('Bundle release ID does not match the activation')
    if policy['branding']['enabled']:
        for key, asset in policy['branding'].items():
            if key != 'enabled' and not (candidate / 'public' / asset.lstrip('/')).is_file():
                raise RuntimeError('Release is missing its configured branding package')
    if not require_safe_rollback:
        # Even a previously approved marker can become unreadable during recovery.
        check_queue_stop_permission()
    # Values are compared inside PHP, never printed. The database/user prefix is
    # deliberately separate from the consumer application's provisioned names.
    verification = r'''
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
$policy = json_decode($argv[4], true, flags: JSON_THROW_ON_ERROR);
$catalog = 'bootstrap/api-catalog.json';
$c = config('database.connections.'.config('database.default'));
// env() yields DB_PORT as a string and an unset DB_SOCKET as '', while the policy holds an integer
// port and a null socket. Normalize both sides; any other difference still fails.
$port = $c['port'] ?? null;
$socket = $c['unix_socket'] ?? null;
$brandingValid = true;
foreach ($policy['branding'] as $key => $expected) {
    $brandingValid = $brandingValid && config('branding.'.$key) === $expected;
}
$valid = config('database.default') === 'mysql'
    && empty($c['url'])
    && ($c['database'] ?? null) === $argv[1]
    && ($c['username'] ?? null) === $policy['database_user']
    && ($c['host'] ?? null) === $policy['database_host']
    && (is_int($port) || (is_string($port) && preg_match('/^[1-9][0-9]*$/', $port) === 1))
    && (int) $port === $policy['database_port']
    && ($socket === '' ? null : $socket) === $policy['database_socket']
    && rtrim(config('app.url', ''), '/') === $argv[2]
    && config('app.env') === $argv[3]
    && ($argv[3] !== 'production' || config('app.debug') === false)
    && config('app.key')
    && $app->make(Illuminate\Contracts\Encryption\Encrypter::class)
    && config('app.name') === $policy['application_name']
    && (config('auth-manager.profile') === 'bherila' ? 'identity' : config('auth-manager.profile')) === $policy['profile']
    && $brandingValid
    && config('session.driver') === 'database'
    && in_array(config('session.connection'), [null, 'mysql'], true)
    && config('cache.default') === 'database'
    && in_array(config('cache.stores.database.connection'), [null, 'mysql'], true)
    && config('queue.default') === 'database'
    && in_array(config('queue.connections.database.connection'), [null, 'mysql'], true)
    && config('session.domain') === null
    && str_starts_with(config('session.cookie', ''), 'auth_manager_')
    && config('session.secure') === true
    && config('session.http_only') === true;
// Laravel can also store maintenance in a shared cache without a down file.
if ($valid && $argv[5] !== 'guarded' && $app->isDownForMaintenance()) {
    fwrite(STDERR, "Maintenance is active. Recover with --require-safe-rollback.\n");
    $valid = false;
}
// A release that carries a catalog must read that file: not an older provider that does not look for
// one, and not a file or inline catalog named by the environment, even one with the same content.
if (file_exists($catalog) && realpath((string) (config('auth-manager.api_catalog')['file'] ?? '')) !== realpath($catalog)) {
    fwrite(STDERR, "The release carries an API catalog that its provider does not use. Remove AUTH_MANAGER_API_CATALOG and AUTH_MANAGER_API_CATALOG_JSON from the environment, or deploy a provider release that reads the carried catalog.\n");
    $valid = false;
}
exit($valid ? 0 : 1);
'''
    run('php', '-r', verification, database, url,
        'production' if environment == 'prod' else 'staging', json.dumps(policy),
        'guarded' if require_safe_rollback else 'ordinary', cwd=candidate)
    # Before migrations, so a refused catalog leaves the previous release as it was.
    check_api_catalog(candidate)
    # Only reviewed backward-compatible migrations are eligible: failure here
    # leaves the old current symlink untouched. Schema rollback is never automatic.
    activation_attempted = False
    try:
        run('php', 'artisan', 'migrate', '--force', '--no-interaction', cwd=candidate)
        for command in ('config:cache', 'route:cache', 'view:cache'):
            run('php', 'artisan', command, cwd=candidate)
        # Again with the cached configuration that will serve, in case host settings changed.
        check_api_catalog(candidate)
        activation_attempted = True
        point_current(root, candidate)
        if require_safe_rollback:
            # A previous guarded failure can have left shared maintenance set.
            run('php', 'artisan', 'up', '--no-interaction', cwd=candidate)
        health(url, sha, release_id)
        restart_queue()
        if on_success is not None:
            on_success()
    except BaseException:
        ignore_termination()
        if not activation_attempted and not require_safe_rollback:
            raise
        if (require_safe_rollback or previous is not None) and not previous_source_is_approved(previous, approved):
            # Read the actual previous artifact while holding the activation
            # lock: a caller's pre-read pointer is not rollback authorization.
            hold_in_maintenance(root, candidate)
            raise
        if previous is not None:
            point_current(root, previous)
            if require_safe_rollback:
                # Reached only with the exact approved predecessor matched above under
                # the lock. A prior guarded failure can have left shared maintenance
                # set; the approved code clears it before its recovery health is checked.
                run('php', 'artisan', 'up', '--no-interaction', cwd=previous)
            restart_queue()
            health(url, (previous / 'public/deployment-revision.txt').read_text().strip(), previous.name)
        else:
            try:
                run('sudo', '-n', '/usr/bin/systemctl', 'stop', 'auth-manager-queue.service')
            finally:
                current.unlink()
        raise


def check_api_catalog(candidate):
    if (candidate / 'bootstrap/api-catalog.json').exists():
        # The reasons name API keys and rules, never values, and go to the protected release log.
        run('php', 'artisan', 'auth-manager:apis:check', '--no-interaction', cwd=candidate, stdout=sys.stderr)


def restart_queue():
    # Fixed provisioned unit only; no app service or caller-selected command.
    run('sudo', '-n', '/usr/bin/systemctl', 'restart', 'auth-manager-queue.service')
    run('sudo', '-n', '/usr/bin/systemctl', 'is-active', '--quiet', 'auth-manager-queue.service')


def status_path(root, release_id):
    return Path(root) / 'incoming' / (release_id + '.status.json')


def fsync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_status(root, release_id, sha, state, engine_sha):
    root = validate_location(root, release_id, sha, engine_sha)
    path = status_path(root, release_id)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + release_id + '.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w') as handle:
            json.dump(status_record(release_id, sha, state, engine_sha), handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def reserve_status(root, release_id, sha, engine_sha):
    path = status_path(root, release_id)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + release_id + '.', suffix='.tmp', dir=path.parent)
    linked = False
    try:
        with os.fdopen(descriptor, 'w') as handle:
            json.dump(status_record(release_id, sha, 'queued', engine_sha), handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
        linked = True
        fsync_directory(path.parent)
    except BaseException:
        # Only roll back a reservation made by this invocation.
        if linked and path.exists() and path.samefile(temporary):
            path.unlink()
        raise
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def launch_worker(root, environment, release_id, sha, url, database, engine_sha, archive_sha256,
                  require_safe_rollback=False, safe_rollback_revisions=(), sign_in_approval=None):
    safe_rollback_revisions = validate_rollback_guard(require_safe_rollback, safe_rollback_revisions)
    validate_digest(archive_sha256)
    approved_predecessors(sign_in_approval, sha)
    guard_arguments = ['--sign-in-approval', sign_in_approval]
    if require_safe_rollback:
        guard_arguments.append('--require-safe-rollback')
    for revision in safe_rollback_revisions:
        guard_arguments.extend(['--safe-rollback-revision', revision])
    root, _policy = validate_target(root, environment, release_id, sha, url, database, engine_sha)
    engine = validate_engine(root, release_id, engine_sha)
    os.umask(0o077)
    # Reserving a release status prevents a duplicate launch after transport loss.
    reserve_status(root, release_id, sha, engine_sha)
    requested = False
    try:
        log = root / 'incoming' / (release_id + '.log')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(log, flags, 0o600)
        os.close(descriptor)
        requested = True
        subprocess.run([
            'systemd-run', '--user', '--quiet', '--collect',
            '--unit=auth-manager-' + environment + '-' + release_id,
            '--property=Type=exec', '--property=RuntimeMaxSec=900',
            '--property=TimeoutStopSec=900', '--property=UMask=0077',
            '--property=StandardOutput=append:' + str(log),
            '--property=StandardError=append:' + str(log),
            sys.executable, str(engine), 'worker', '--root', str(root), '--environment', environment,
            '--release-id', release_id, '--app-sha', sha, '--engine-sha', engine_sha,
            '--archive-sha256', archive_sha256, '--url', url, '--database', database, *guard_arguments,
        ], check=True, stdin=subprocess.DEVNULL, timeout=30)
    except OSError:
        # exec/spawn failed locally: no manager acknowledgement is ambiguous.
        write_status(root, release_id, sha, 'failed', engine_sha)
        raise
    except BaseException:
        # Once the manager has been contacted, timeout/nonzero exit can be
        # ambiguous: the independent worker may already be running or committed.
        # Only the worker may publish terminal status after that point.
        if not requested:
            write_status(root, release_id, sha, 'failed', engine_sha)
        raise
    print('Detached activation launched; poll the persisted release status')


def ignore_termination():
    while True:
        try:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            return
        except InterruptedError:
            continue
        except (OSError, ValueError):
            # If disposition changes fail, block delivery for rollback and exit.
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
            return


def publish_failure(root, release_id, sha, engine_sha):
    # Rollback has already completed by the time this runs. A repeated stop signal
    # (a second manual stop while rollback finished) must not leave the persisted
    # state at 'running': stop honouring SIGTERM first, and if the handler still
    # fires in the instant before that takes effect, retry the write rather than
    # exit without a terminal status. Failing to change the disposition is not a
    # reason to skip the write.
    while True:
        try:
            try:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
            write_status(root, release_id, sha, 'failed', engine_sha)
            return
        except InterruptedError:
            continue


def worker(root, environment, release_id, sha, url, database, engine_sha, archive_sha256,
           require_safe_rollback=False, safe_rollback_revisions=(), sign_in_approval=None):
    safe_rollback_revisions = validate_rollback_guard(require_safe_rollback, safe_rollback_revisions)
    root = validate_location(root, release_id, sha, engine_sha)
    validate_engine(root, release_id, engine_sha)
    def terminate(_signal, _frame):
        raise InterruptedError('Activation service was interrupted')
    committed = False
    def complete():
        nonlocal committed
        # Health is verified. Finish this short commit or its I/O-failure rollback
        # without interruption; success publication must be the last fallible step.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        write_status(root, release_id, sha, 'succeeded', engine_sha)
        committed = True
    try:
        os.umask(0o077)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, terminate)
        with (root / '.deploy.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            root, policy = validate_target(root, environment, release_id, sha, url, database, engine_sha)
            write_status(root, release_id, sha, 'running', engine_sha)
            activate(root, environment, release_id, sha, url, database, engine_sha, archive_sha256, policy, on_success=complete,
                     require_safe_rollback=require_safe_rollback, safe_rollback_revisions=safe_rollback_revisions,
                     sign_in_approval=sign_in_approval)
    except BaseException:
        if not committed:
            publish_failure(root, release_id, sha, engine_sha)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    if sys.argv[1:2] == ['approve-sign-in']:
        parser.prog += ' approve-sign-in'
        parser.add_argument('--repository', required=True)
        parser.add_argument('--app-sha', dest='sha', required=True)
        parser.add_argument('--previous-sha', dest='predecessors', action='append', default=[])
        try:
            print(approve_sign_in(**vars(parser.parse_args(sys.argv[2:]))))
        except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
            parser.error(str(error))
        sys.exit(0)
    parser.add_argument('mode', choices=['start', 'worker'])
    parser.add_argument('--sign-in-approval', required=True)
    for name in ('root', 'environment', 'release-id', 'engine-sha', 'archive-sha256', 'url', 'database'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--app-sha', dest='sha', required=True)
    parser.add_argument('--require-safe-rollback', action='store_true')
    parser.add_argument('--safe-rollback-revision', dest='safe_rollback_revisions', action='append', default=[])
    args = vars(parser.parse_args())
    mode = args.pop('mode')
    (launch_worker if mode == 'start' else worker)(**args)
