<?php
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/db.php';


$data = input_json();
$username = trim($data['username'] ?? '');
$password = $data['password'] ?? '';
$email = trim($data['email'] ?? '');


if ($username === '' || $password === '') {
http_response_code(400);
echo json_encode(['status' => false, 'message' => 'username dan password wajib']);
exit;
}


$conn = db_connect();
// cek ada user
$stmt = $conn->prepare('SELECT id FROM users WHERE username = ? LIMIT 1');
$stmt->bind_param('s', $username);
$stmt->execute();
$stmt->store_result();
if ($stmt->num_rows > 0) {
http_response_code(409);
echo json_encode(['status' => false, 'message' => 'username sudah dipakai']);
exit;
}
$stmt->close();


$hash = password_hash($password, PASSWORD_DEFAULT);
$stmt = $conn->prepare('INSERT INTO users (username, email, password) VALUES (?, ?, ?)');
$stmt->bind_param('sss', $username, $email, $hash);
$res = $stmt->execute();
if ($res) {
echo json_encode(['status' => true, 'message' => 'registrasi berhasil']);
} else {
http_response_code(500);
echo json_encode(['status' => false, 'message' => 'gagal registrasi']);
}
$stmt->close();