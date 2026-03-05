<?php
// tests/samples/clean.php
// Uses prepared statements — no SQL injection risk.

$conn = new mysqli("localhost", "root", "", "mydb");

$stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
$stmt->bind_param("i", $_GET['id']);
$stmt->execute();
$result = $stmt->get_result();
?>
