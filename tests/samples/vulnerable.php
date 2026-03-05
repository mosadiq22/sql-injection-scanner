<?php
// tests/samples/vulnerable.php
// This file intentionally contains SQL injection vulnerabilities for testing.

$conn = mysqli_connect("localhost", "root", "", "mydb");

// Vulnerability 1: Direct superglobal in dynamic query
$id    = $_GET['id'];
$query = "SELECT * FROM users WHERE id=" . $id;
mysqli_query($conn, $query);

// Vulnerability 2: $_POST used inline in execution
$name  = $_POST['username'];
$query2 = "SELECT * FROM accounts WHERE name='" . $name . "'";
mysqli_query($conn, $query2);

// Vulnerability 3: Cookie-based injection
$token = $_COOKIE['session'];
$q3    = "SELECT * FROM sessions WHERE token='" . $token . "'";
$conn->query($q3);
?>
