<?php
$stmt = $pdo->prepare("SELECT * FROM orders WHERE id = :id");
$stmt->execute(["id" => $_GET["id"]]);
echo htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");
$data = json_decode($_POST["payload"], true);
?>