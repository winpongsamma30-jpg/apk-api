<?php
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/db.php';

$token = get_bearer_token();
if (!$token) {
    http_response_code(401);
    echo json_encode(['status' => false, 'message' => 'Token diperlukan']);
    exit;
}

$payload = jwt_decode($token);
if (!$payload) {
    http_response_code(401);
    echo json_encode(['status' => false, 'message' => 'Token tidak valid atau kadaluarsa']);
    exit;
}

// akses berhasil
$user_id = $payload['sub'];

$conn = db_connect();

$stmt = $conn->prepare('SELECT id, username, email, created_at FROM users WHERE id = ? LIMIT 1');
$stmt->bind_param('i', $user_id);
$stmt->execute();

$res = $stmt->get_result();
$user = $res->fetch_assoc();

echo json_encode([
    'status' => true,
    'message' => 'akses diterima',
    'user' => $user
]);
