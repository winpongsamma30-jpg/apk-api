<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/db.php';


$data = input_json();
$username = trim($data['username'] ?? '');
$password = $data['password'] ?? '';


if ($username === '' || $password === '') {
http_response_code(400);
echo json_encode(['status' => false, 'message' => 'username dan password wajib']);
exit;
}


$conn = db_connect();
$stmt = $conn->prepare('SELECT id, password FROM users WHERE username = ? LIMIT 1');
$stmt->bind_param('s', $username);
$stmt->execute();
$res = $stmt->get_result();
$user = $res->fetch_assoc();
if (!$user || !password_verify($password, $user['password'])) {
http_response_code(401);
echo json_encode(['status' => false, 'message' => 'username atau password salah']);
exit;
}


$user_id = (int) $user['id'];
// buat access token (JWT)
$payload = ['sub' => $user_id, 'username' => $username];
$access_token = jwt_encode($payload, ACCESS_TOKEN_EXP);


// buat refresh token random dan simpan di DB
$refresh_token = bin2hex(random_bytes(40));
$expires_at = date('Y-m-d H:i:s', time() + REFRESH_TOKEN_EXP);
$stmt = $conn->prepare('INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (?, ?, ?)');
$stmt->bind_param('iss', $user_id, $refresh_token, $expires_at);
$stmt->execute();


echo json_encode([
'status' => true,
'access_token' => $access_token,
'expires_in' => ACCESS_TOKEN_EXP,
'token_type' => 'Bearer',
'refresh_token' => $refresh_token
]);