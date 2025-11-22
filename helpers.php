<?php
// helpers.php
require_once __DIR__ . '/config.php';

header('Content-Type: application/json; charset=utf-8');
// CORS (sesuaikan di produksi)
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// =============================
// INPUT JSON
// =============================
function input_json() {
    $raw = file_get_contents('php://input');
    $data = json_decode($raw, true);
    return is_array($data) ? $data : [];
}

// =============================
// BASE64URL
// =============================
function base64url_encode($data) {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function base64url_decode($data) {
    $remainder = strlen($data) % 4;
    if ($remainder) {
        $data .= str_repeat('=', 4 - $remainder);
    }
    return base64_decode(strtr($data, '-_', '+/'));
}

// =============================
// JWT ENCODE
// =============================
function jwt_encode($payload, $exp_seconds = ACCESS_TOKEN_EXP) {
    $header = ['typ' => 'JWT', 'alg' => 'HS256'];
    $now = time();

    $payload['iat'] = $now;
    $payload['exp'] = $now + $exp_seconds;
    $payload['iss'] = JWT_ISS;

    $segments = [];
    $segments[] = base64url_encode(json_encode($header));
    $segments[] = base64url_encode(json_encode($payload));

    $signing_input = implode('.', $segments);
    $signature = hash_hmac('sha256', $signing_input, JWT_SECRET, true);

    $segments[] = base64url_encode($signature);

    return implode('.', $segments);
}

// =============================
// JWT DECODE
// =============================
function jwt_decode($jwt) {
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) return null;

    list($b64header, $b64payload, $b64sig) = $parts;

    $header  = json_decode(base64url_decode($b64header), true);
    $payload = json_decode(base64url_decode($b64payload), true);
    $sig     = base64url_decode($b64sig);

    if (!$header || !$payload || !$sig) return null;

    if (($header['alg'] ?? '') !== 'HS256') return null;

    $valid_sig = hash_hmac('sha256', $b64header . '.' . $b64payload, JWT_SECRET, true);

    if (!hash_equals($valid_sig, $sig)) return null;

    if (isset($payload['exp']) && time() > $payload['exp']) return null;

    return $payload; // ← WAJIB ADA
}

// =============================
// GET BEARER TOKEN
// =============================
function get_bearer_token() {
    $headers = null;

    if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        $headers = trim($_SERVER['HTTP_AUTHORIZATION']);
    }
    elseif (function_exists('apache_request_headers')) {
        $requestHeaders = apache_request_headers();
        if (isset($requestHeaders['Authorization'])) {
            $headers = trim($requestHeaders['Authorization']);
        }
    }

    if (!$headers) return null;

    if (preg_match('/Bearer\s+(\S+)/', $headers, $matches)) {
        return $matches[1];
    }

    return null;
}
