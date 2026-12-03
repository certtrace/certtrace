<?php
/**
 * CertTrace proof checker.
 *
 * Licence: Apache-2.0
 *
 * Checks that a certificate file matches a CertTrace proof file (format v0.1 or v0.2) or a raw OpenTimestamps (.ots)
 * proof, without asking the issuer. For a signed (v0.2) proof it also checks the issuer's Ed25519 signature against the
 * key document the proof names (spec v0.2, sections 4a-4c and 6). Plain PHP 7.4+ with the bundled sodium extension, no
 * other dependencies, one file.
 *
 * Usage:
 *   php check-proof.php CERTIFICATE_FILE PROOF [--check-chain] [--key-file=KEYS.json] [--signed-only]
 *
 *   PROOF                a CertTrace proof JSON file, or a raw .ots file
 *   --check-chain        also look the Bitcoin block up on a public block explorer (blockstream.info) and compare its
 *                        Merkle root; off by default
 *   --key-file=FILE      check the signature against a saved copy of the issuer's key document instead of downloading
 *                        it from the proof's signature.key_url (offline use)
 *   --signed-only  fail when the proof is not signed
 *
 * Network: only a signed proof without --key-file downloads one file, the key document at signature.key_url (https only,
 * no redirects, same host as issuer.url). Nothing else is fetched unless --check-chain is given.
 *
 * Exit codes: 0 = the file matches the proof (and the signature and chain, when checked); 1 = no match, bad signature
 * or invalid proof; 2 = usage.
 */

const OTS_MAGIC = "\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
const TAG_PENDING = "\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e";
const TAG_BITCOIN = "\x05\x88\x96\x0d\x73\xd7\x19\x01";

class ProofError extends Exception
{
}

/** The signature was checked and does not match (the proof was edited, or signed by another key). */
final class SignatureMismatch extends ProofError
{
}

function out(string $line): void
{
    fwrite(STDOUT, $line."\n");
}

function fail(string $line): void
{
    out('FAIL: '.$line);
    exit(1);
}

// ---- minimal .ots decoder ----------------------------------------------------------------------------------------

final class Reader
{
    private $b;
    private $pos = 0;

    public function __construct(string $b)
    {
        $this->b = $b;
    }

    public function bytes(int $n): string
    {
        if ($n < 0 || $this->pos + $n > strlen($this->b)) {
            throw new ProofError('truncated proof');
        }
        $s = substr($this->b, $this->pos, $n);
        $this->pos += $n;

        return $s;
    }

    public function byte(): int
    {
        return ord($this->bytes(1));
    }

    public function varuint(): int
    {
        $value = 0;
        $shift = 0;
        do {
            if ($shift > 56) {
                throw new ProofError('number too large');
            }
            $byte = $this->byte();
            $value |= ($byte & 0x7f) << $shift;
            $shift += 7;
        } while ($byte & 0x80);

        return $value;
    }

    public function varbytes(int $max): string
    {
        $n = $this->varuint();
        if ($n > $max) {
            throw new ProofError('field too long');
        }

        return $this->bytes($n);
    }

    public function done(): bool
    {
        return $this->pos === strlen($this->b);
    }
}

/** Applies one op; returns [name, result]. */
function apply_op(int $tag, ?string $arg, string $msg): array
{
    switch ($tag) {
        case 0xf0: $r = $msg.$arg; $name = 'append '.bin2hex($arg); break;
        case 0xf1: $r = $arg.$msg; $name = 'prepend '.bin2hex($arg); break;
        case 0x08: $r = hash('sha256', $msg, true); $name = 'sha256'; break;
        case 0x02: $r = hash('sha1', $msg, true); $name = 'sha1'; break;
        case 0x03: $r = hash('ripemd160', $msg, true); $name = 'ripemd160'; break;
        default: throw new ProofError(sprintf('unsupported operation 0x%02x', $tag));
    }
    if (strlen($r) > 4096) {
        throw new ProofError('operation result too long');
    }

    return [$name, $r];
}

/**
 * Reads a timestamp tree starting from $msg, replaying every op. Collects attestations as
 * ['kind' => pending|bitcoin|unknown, 'value' => uri|height|tag hex, 'msg' => raw message attested].
 */
function read_timestamp(Reader $r, string $msg, array &$attestations, int $depth = 0): void
{
    if ($depth > 256) {
        throw new ProofError('proof too deep');
    }
    $tag = $r->byte();
    while ($tag === 0xff) {
        read_item($r, $msg, $r->byte(), $attestations, $depth);
        $tag = $r->byte();
    }
    read_item($r, $msg, $tag, $attestations, $depth);
}

function read_item(Reader $r, string $msg, int $tag, array &$attestations, int $depth): void
{
    if ($tag === 0x00) {
        $atag = $r->bytes(8);
        $payload = new Reader($r->varbytes(8192));
        if ($atag === TAG_PENDING) {
            $attestations[] = ['kind' => 'pending', 'value' => $payload->varbytes(1000), 'msg' => $msg];
        } elseif ($atag === TAG_BITCOIN) {
            $attestations[] = ['kind' => 'bitcoin', 'value' => $payload->varuint(), 'msg' => $msg];
        } else {
            $attestations[] = ['kind' => 'unknown', 'value' => bin2hex($atag), 'msg' => $msg];
        }

        return;
    }
    $arg = null;
    if ($tag === 0xf0 || $tag === 0xf1) {
        $arg = $r->varbytes(4096);
        if ($arg === '') {
            throw new ProofError('empty operation argument');
        }
    }
    [, $next] = apply_op($tag, $arg, $msg);
    read_timestamp($r, $next, $attestations, $depth + 1);
}

/** Decodes a detached .ots file; returns [file digest, attestations]. */
function read_ots(string $bytes): array
{
    if (strncmp($bytes, OTS_MAGIC, strlen(OTS_MAGIC)) !== 0) {
        throw new ProofError('not an OpenTimestamps proof');
    }
    $r = new Reader(substr($bytes, strlen(OTS_MAGIC)));
    if ($r->varuint() !== 1) {
        throw new ProofError('unsupported .ots version');
    }
    if ($r->byte() !== 0x08) {
        throw new ProofError('only sha256 file proofs are supported');
    }
    $digest = $r->bytes(32);
    $attestations = [];
    read_timestamp($r, $digest, $attestations);
    if (! $r->done()) {
        throw new ProofError('unexpected bytes after the proof');
    }

    return [$digest, $attestations];
}

function http_get_json(string $url)
{
    $ctx = stream_context_create(['http' => ['timeout' => 15, 'header' => "Accept: application/json\r\n"]]);
    $body = @file_get_contents($url, false, $ctx);
    if ($body === false) {
        throw new ProofError('could not reach '.$url);
    }
    $json = json_decode($body, true);

    return $json === null ? trim($body) : $json;
}

/** True when the block at $height has a Merkle root equal to $msg (Bitcoin stores it byte-reversed for display). */
function block_matches(int $height, string $msg): bool
{
    $hash = http_get_json('https://blockstream.info/api/block-height/'.$height);
    if (! is_string($hash) || ! preg_match('/^[0-9a-f]{64}$/', $hash)) {
        throw new ProofError('no block at height '.$height);
    }
    $block = http_get_json('https://blockstream.info/api/block/'.$hash);
    if (! is_array($block) || ! isset($block['merkle_root'])) {
        throw new ProofError('could not read block '.$height);
    }
    if (isset($block['timestamp'])) {
        out('  block '.$height.' time: '.gmdate('Y-m-d H:i:s', (int) $block['timestamp']).' UTC');
    }

    return hash_equals(strtolower($block['merkle_root']), bin2hex(strrev($msg)));
}

// ---- signature (spec v0.2) -----------------------------------------------------------------------------------------
// RFC 8785 (JCS) for the value types a proof uses. The issuer uses the same rules.

const MAX_SAFE_INTEGER = 9007199254740991;

function jcs($v): string
{
    if ($v === null) {
        return 'null';
    }
    if ($v === true) {
        return 'true';
    }
    if ($v === false) {
        return 'false';
    }
    if (is_int($v)) {
        if ($v > MAX_SAFE_INTEGER || $v < -MAX_SAFE_INTEGER) {
            throw new ProofError('integer outside the exact JSON number range');
        }

        return (string) $v;
    }
    if (is_float($v)) {
        throw new ProofError('the proof contains a non-integer number');
    }
    if (is_string($v)) {
        return jcs_string($v);
    }
    if (is_array($v)) { // json_decode without assoc: arrays are JSON arrays, objects are stdClass
        return '['.implode(',', array_map('jcs', $v)).']';
    }
    if ($v instanceof stdClass) {
        $members = [];
        foreach (get_object_vars($v) as $k => $val) {
            $members[(string) $k] = $val;
        }
        $keys = array_map('strval', array_keys($members));
        $sort = [];
        foreach ($keys as $k) {
            $sort[$k] = utf16be($k);
        }
        usort($keys, function ($a, $b) use ($sort) {
            return strcmp($sort[$a], $sort[$b]);
        });
        $out = [];
        foreach ($keys as $k) {
            $out[] = jcs_string($k).':'.jcs($members[$k]);
        }

        return '{'.implode(',', $out).'}';
    }
    throw new ProofError('unsupported JSON value');
}

function jcs_string(string $s): string
{
    if (preg_match('//u', $s) !== 1) {
        throw new ProofError('the proof contains invalid UTF-8');
    }
    $short = ["\x08" => '\b', "\t" => '\t', "\n" => '\n', "\x0c" => '\f', "\r" => '\r', '"' => '\"', '\\' => '\\\\'];

    return '"'.preg_replace_callback('/[\x00-\x1f"\\\\]/', function ($m) use ($short) {
        return isset($short[$m[0]]) ? $short[$m[0]] : sprintf('\u%04x', ord($m[0]));
    }, $s).'"';
}

/** UTF-8 to UTF-16BE, so member names sort by UTF-16 code units (RFC 8785 section 3.2.3). */
function utf16be(string $s): string
{
    $out = '';
    foreach (preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY) as $ch) {
        $b = array_values(unpack('C*', $ch));
        $n = count($b);
        if ($n === 1) {
            $cp = $b[0];
        } elseif ($n === 2) {
            $cp = (($b[0] & 0x1f) << 6) | ($b[1] & 0x3f);
        } elseif ($n === 3) {
            $cp = (($b[0] & 0x0f) << 12) | (($b[1] & 0x3f) << 6) | ($b[2] & 0x3f);
        } else {
            $cp = (($b[0] & 0x07) << 18) | (($b[1] & 0x3f) << 12) | (($b[2] & 0x3f) << 6) | ($b[3] & 0x3f);
        }
        if ($cp >= 0x10000) {
            $cp -= 0x10000;
            $out .= pack('n2', 0xd800 | ($cp >> 10), 0xdc00 | ($cp & 0x3ff));
        } else {
            $out .= pack('n', $cp);
        }
    }

    return $out;
}

/**
 * True when any JSON object in $text (already known to be valid JSON) repeats a member name. PHP keeps the last copy,
 * other readers may keep the first, so a signed proof with repeated names is refused rather than shown two ways.
 */
function has_duplicate_keys(string $text): bool
{
    $stack = [];
    $n = strlen($text);
    for ($i = 0; $i < $n; $i++) {
        $c = $text[$i];
        if ($c === '"') {
            $j = $i + 1;
            while ($j < $n && $text[$j] !== '"') {
                $j += $text[$j] === '\\' ? 2 : 1;
            }
            $top = count($stack) - 1;
            if ($top >= 0 && is_array($stack[$top]) && $stack[$top]['expect']) {
                $key = json_decode(substr($text, $i, $j - $i + 1));
                if (isset($stack[$top]['keys'][$key])) {
                    return true;
                }
                $stack[$top]['keys'][$key] = true;
                $stack[$top]['expect'] = false;
            }
            $i = $j;
        } elseif ($c === '{') {
            $stack[] = ['keys' => [], 'expect' => true];
        } elseif ($c === '[') {
            $stack[] = null;
        } elseif ($c === '}' || $c === ']') {
            array_pop($stack);
        } elseif ($c === ',' && $stack !== [] && is_array($stack[count($stack) - 1])) {
            $stack[count($stack) - 1]['expect'] = true;
        }
    }

    return false;
}

function b64url_decode($text)
{
    if (! is_string($text) || ! preg_match('/^[A-Za-z0-9_-]*$/', $text)) {
        return null;
    }
    $b = base64_decode(strtr($text, '-_', '+/'), true);

    return $b === false ? null : $b;
}

function is_date($v): bool
{
    return is_string($v) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $v)
        && checkdate((int) substr($v, 5, 2), (int) substr($v, 8, 2), (int) substr($v, 0, 4));
}

/** Downloads the key document: https only, no redirects, at most 64 KB. */
function fetch_key_document(string $url): string
{
    $ctx = stream_context_create([
        'http' => ['timeout' => 15, 'follow_location' => 0, 'max_redirects' => 0, 'ignore_errors' => true,
            'header' => "Accept: application/json\r\n"],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);
    $fh = @fopen($url, 'rb', false, $ctx);
    if ($fh === false) {
        throw new ProofError('could not reach the key document at '.$url);
    }
    $meta = stream_get_meta_data($fh);
    $status = isset($meta['wrapper_data'][0]) ? (string) $meta['wrapper_data'][0] : '';
    $body = stream_get_contents($fh, 65537);
    fclose($fh);
    if (! preg_match('#^HTTP/\S+\s+200\b#', $status)) {
        throw new ProofError('the key document at '.$url.' answered "'.trim($status).'" (redirects are not followed)');
    }
    if ($body === false || strlen($body) > 65536) {
        throw new ProofError('the key document at '.$url.' is missing or too large');
    }

    return $body;
}

/**
 * Checks the proof's signature (spec v0.2 section 6). Returns the lines to print on success; throws ProofError otherwise.
 * $proofText is the proof file as read; it is decoded again here with JSON objects kept as objects for canonicalization.
 */
function check_signature(string $proofText, ?string $keyFile): array
{
    if (has_duplicate_keys($proofText)) {
        throw new ProofError('the proof repeats a field name');
    }
    $proof = json_decode($proofText, false, 64);
    if (! $proof instanceof stdClass || ! isset($proof->signature) || ! $proof->signature instanceof stdClass) {
        throw new ProofError('signature is not an object');
    }
    $sig = $proof->signature;
    foreach (['alg', 'kid', 'key_url', 'value'] as $f) {
        if (! isset($sig->$f) || ! is_string($sig->$f)) {
            throw new ProofError('signature.'.$f.' is missing');
        }
    }
    if ($sig->alg !== 'Ed25519') {
        throw new ProofError('unsupported signature algorithm "'.$sig->alg.'"');
    }

    // The key must be published by the issuer named in the proof: https, on the same host as issuer.url.
    $keyUrl = $sig->key_url;
    $k = parse_url($keyUrl);
    $issuerHost = isset($proof->issuer->url) && is_string($proof->issuer->url) ? parse_url($proof->issuer->url, PHP_URL_HOST) : null;
    if (! is_array($k) || strtolower($k['scheme'] ?? '') !== 'https' || empty($k['host']) || isset($k['user']) || isset($k['pass'])) {
        throw new ProofError('signature.key_url must be a plain https address');
    }
    if (! is_string($issuerHost) || strtolower($issuerHost) !== strtolower($k['host'])) {
        throw new ProofError('signature.key_url is not on the issuer\'s host ('.($issuerHost ?: 'none').')');
    }

    if ($keyFile !== null) {
        $docText = @file_get_contents($keyFile);
        if ($docText === false) {
            throw new ProofError('cannot read the key file '.$keyFile);
        }
    } else {
        $docText = fetch_key_document($keyUrl);
    }
    $doc = json_decode($docText, true, 16);
    if (! is_array($doc) || ($doc['format'] ?? null) !== 'certtrace-keys' || ! isset($doc['keys']) || ! is_array($doc['keys'])) {
        throw new ProofError('the key document is not a certtrace-keys document');
    }

    $entry = null;
    foreach ($doc['keys'] as $candidate) {
        if (is_array($candidate) && ($candidate['kid'] ?? null) === $sig->kid) {
            $entry = $candidate;
            break;
        }
    }
    if ($entry === null) {
        throw new ProofError('the key document does not list key '.$sig->kid);
    }
    $public = b64url_decode($entry['public_key'] ?? null);
    if ($public === null || strlen($public) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || ($entry['alg'] ?? null) !== 'Ed25519'
        || substr(hash('sha256', $public), 0, 16) !== $sig->kid) {
        throw new ProofError('the key document\'s entry for key '.$sig->kid.' is malformed');
    }
    $status = $entry['status'] ?? null;
    if ($status === 'revoked') {
        throw new ProofError('key '.$sig->kid.' is revoked: the issuer withdrew it, so its signatures are not trusted');
    }
    if ($status !== 'active' && $status !== 'retired') {
        throw new ProofError('key '.$sig->kid.' has an unknown status');
    }
    $generated = isset($proof->generated_at) && is_string($proof->generated_at) ? $proof->generated_at : '';
    if (! preg_match('/^(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}Z$/', $generated, $m)) {
        throw new ProofError('generated_at is missing or not ISO 8601 UTC');
    }
    $day = $m[1];
    $from = $entry['valid_from'] ?? null;
    $until = $entry['valid_until'] ?? null;
    if (! is_date($from) || ($until !== null && ! is_date($until))) {
        throw new ProofError('the key document\'s dates for key '.$sig->kid.' are malformed');
    }
    if ($day < $from || ($until !== null && $day > $until)) {
        throw new ProofError('key '.$sig->kid.' was not valid on '.$day.' (valid '.$from.' to '.($until ?? 'now').')');
    }

    $value = b64url_decode($sig->value);
    if ($value === null || strlen($value) !== SODIUM_CRYPTO_SIGN_BYTES) {
        throw new ProofError('signature.value is not a base64url Ed25519 signature');
    }
    unset($proof->signature->value);
    if (! sodium_crypto_sign_verify_detached($value, jcs($proof), $public)) {
        throw new SignatureMismatch('signature does not match: the proof was changed after the issuer signed it, or was not signed with key '.$sig->kid);
    }

    $issuerName = isset($doc['issuer']['name']) && is_string($doc['issuer']['name']) ? $doc['issuer']['name'] : 'unknown';
    $lines = [
        'signature OK: key published at '.$keyUrl.($keyFile !== null ? ' (checked against the saved copy '.$keyFile.')' : ''),
        'signed by '.$issuerName.' (key '.$sig->kid.', '.$status.', valid '.$from.' to '.($until ?? 'now').')',
    ];
    $proofIssuer = isset($proof->issuer->name) && is_string($proof->issuer->name) ? $proof->issuer->name : '';
    if ($proofIssuer !== $issuerName) {
        $lines[] = 'note: the proof names the issuer "'.$proofIssuer.'"; the key document names "'.$issuerName.'".';
    }

    return $lines;
}

// ---- main ---------------------------------------------------------------------------------------------------------

$checkChain = false;
$signedOnly = false;
$keyFile = null;
$args = [];
foreach (array_slice($argv, 1) as $a) {
    if ($a === '--check-chain') {
        $checkChain = true;
    } elseif ($a === '--signed-only') {
        $signedOnly = true;
    } elseif (strncmp($a, '--key-file=', 11) === 0 && strlen($a) > 11) {
        $keyFile = substr($a, 11);
    } elseif (strncmp($a, '--', 2) === 0) {
        $args = [];
        break;
    } else {
        $args[] = $a;
    }
}
if (count($args) !== 2) {
    fwrite(STDERR, "Usage: php check-proof.php CERTIFICATE_FILE PROOF [--check-chain] [--key-file=KEYS.json] [--signed-only]\n");
    exit(2);
}
[$certPath, $proofPath] = $args;
if (! is_file($certPath) || ! is_readable($certPath) || ! is_file($proofPath) || ! is_readable($proofPath)) {
    fwrite(STDERR, "Cannot read the certificate file or the proof.\n");
    exit(2);
}

$cert = file_get_contents($certPath);
$proof = file_get_contents($proofPath);
$fingerprint = hash('sha256', $cert);
out('Certificate fingerprint (sha256): '.$fingerprint);

try {
    $ots = null;
    $claimedStatus = null;
    if (strncmp($proof, OTS_MAGIC, strlen(OTS_MAGIC)) === 0) {
        out('Proof: OpenTimestamps file');
        if ($signedOnly) {
            fail('not signed: a raw .ots file carries no issuer signature.');
        }
        $ots = $proof;
    } else {
        $json = json_decode($proof, true);
        if (! is_array($json)) {
            throw new ProofError('the proof is neither JSON nor an .ots file');
        }
        if (($json['format'] ?? null) !== 'certtrace-proof') {
            throw new ProofError('not a certtrace-proof file');
        }
        $version = (string) ($json['version'] ?? '');
        if (! preg_match('/^0\.\d+$/', $version)) {
            throw new ProofError('unsupported version "'.$version.'"');
        }
        out('Proof: CertTrace proof file, version '.$version);
        $claimed = strtolower((string) ($json['certificate']['fingerprint'] ?? ''));
        if (! hash_equals($claimed, $fingerprint)) {
            fail('no match: the file is not the certificate this proof describes.');
        }
        if (isset($json['certificate']['byte_size']) && (int) $json['certificate']['byte_size'] !== strlen($cert)) {
            fail('no match: the file size differs from the proof.');
        }
        out('OK: the file matches the proof\'s fingerprint ('.strlen($cert).' bytes).');

        if (array_key_exists('signature', $json)) {
            if (! function_exists('sodium_crypto_sign_verify_detached')) {
                fwrite(STDERR, "This proof is signed; checking it needs PHP's sodium extension.\n");
                exit(2);
            }
            try {
                foreach (check_signature($proof, $keyFile) as $line) {
                    out($line);
                }
            } catch (SignatureMismatch $e) {
                fail($e->getMessage());
            } catch (ProofError $e) {
                fail('signature not checked: '.$e->getMessage());
            }
        } elseif ($version !== '0.1') {
            fail('a version '.$version.' proof must be signed, and this one has no signature.');
        } elseif ($signedOnly) {
            fail('not signed: this is a version 0.1 proof, so who issued it cannot be checked from the file alone.');
        } else {
            out('Signature: none (version 0.1 proof). Who issued it is not checked; ask the issuer\'s check address.');
        }
        $claimedStatus = $json['timestamp']['status'] ?? null;
        if (! empty($json['timestamp']['ots'])) {
            $ots = base64_decode((string) $json['timestamp']['ots'], true);
            if ($ots === false) {
                throw new ProofError('timestamp.ots is not valid base64');
            }
        }
    }

    if ($ots === null) {
        out('Timestamp: '.($claimedStatus ?: 'none').'; no .ots in the proof yet, so the time cannot be checked. Ask the issuer for a newer proof later.');
        exit(0);
    }

    [$digest, $attestations] = read_ots($ots);
    if (! hash_equals(bin2hex($digest), $fingerprint)) {
        fail('no match: the timestamp proof is for a different file.');
    }
    out('OK: the timestamp proof starts from this file\'s fingerprint.');
    if ($attestations === []) {
        throw new ProofError('the timestamp proof has no attestations');
    }

    $bitcoin = 0;
    $chainOk = true;
    foreach ($attestations as $a) {
        if ($a['kind'] === 'pending') {
            out('  pending at calendar '.$a['value'].' (commitment '.bin2hex($a['msg']).')');
        } elseif ($a['kind'] === 'bitcoin') {
            $bitcoin++;
            out('  Bitcoin block '.$a['value'].', Merkle root '.bin2hex(strrev($a['msg'])));
            if ($checkChain) {
                if (block_matches((int) $a['value'], $a['msg'])) {
                    out('  OK: block '.$a['value'].' has this Merkle root.');
                } else {
                    out('  FAIL: block '.$a['value'].' has a different Merkle root.');
                    $chainOk = false;
                }
            }
        } else {
            out('  unknown attestation type '.$a['value']);
        }
    }

    if ($claimedStatus === 'confirmed' && $bitcoin === 0) {
        fail('the proof says confirmed but its .ots reaches no Bitcoin block.');
    }
    if ($bitcoin === 0) {
        out('Timestamp: pending (not yet in a Bitcoin block).');
    } elseif (! $checkChain) {
        out('Timestamp: reaches a Bitcoin block; not checked against the Bitcoin chain (use --check-chain).');
    }
    if (! $chainOk) {
        fail('the Bitcoin chain does not match the proof.');
    }
    exit(0);
} catch (ProofError $e) {
    fail('invalid proof: '.$e->getMessage());
}
