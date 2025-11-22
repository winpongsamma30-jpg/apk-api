<?php
// config.php
// Simpan di folder api


// secret untuk JWT — ganti dengan string aman
const JWT_SECRET = 'ganti_dengan_secret_panjang_dan_random123!@#';
// Access token kadaluarsa dalam detik (contoh: 15 menit)
const ACCESS_TOKEN_EXP = 15 * 60;
// Refresh token kadaluarsa (contoh: 30 hari)
const REFRESH_TOKEN_EXP = 30 * 24 * 60 * 60;


// DB
const DB_HOST = '127.0.0.1';
const DB_USER = 'root';
const DB_PASS = '';
const DB_NAME = 'auth_db';


// Optional: domain/issuer
const JWT_ISS = 'my-php-api';