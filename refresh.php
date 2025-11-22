<?php
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/db.php';


$data = input_json();
$refresh_token = $data['refresh_token'] ?? '';
if (!$refresh_token) {
http_response_code(400);
echo json_encode(['status' => false, 'message' => 'refresh_token diperlukan']);
exit;
}


$conn = db_connect();
$stmt = $conn->prepare('SELECT user_id, expires_at FROM refresh_tokens WHERE token = ? LIMIT 1');
$stmt->bind_param('s', $refresh_token);
$stmt->execute();
$res = $stmt->get_result();
$row = $res->fetch_assoc();
if (!$row) {
http_response_code(401);
echo json_encode(['status' => false, 'message' => 'refresh token tidak valid']);
exit;
}


if (strtotime($row['expires_at']) < time()) {
// hapus token yang kadaluarsa
$del = $conn->prepare('DELETE FROM refresh_tokens WHERE token = ?');
$del->bind_param('s', $refresh_token);
$del->execute();


http_response_code(401);
echo json_encode(['status' => false, 'message' => 'refresh token telah kadaluarsa']);
exit;
}


$user_id = (int) $row['user_id'];
// buat access token baru
// ambil username user
$s = $conn->prepare('SELECT username FROM users WHERE id = ? LIMIT 1');
$s->bind_param('i', $user_id);
$ress->execute();
$resu = $s->get_result();
$u = $resu->fetch_assoc();
$username = $u['username'] ?? '';


$access_token = jwt_encode(['sub' => $user_id, 'username' => $username], ACCESS_TOKEN_EXP);


echo json_encode([
'status' => true,
'access_token' => $access_token,
'expires_in' => ACCESS_TOKEN_EXP,
'token_type' => 'Bearer'
]);