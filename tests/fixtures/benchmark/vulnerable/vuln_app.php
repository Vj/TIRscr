<?php
$id = $_GET["id"];
$conn->query("SELECT * FROM orders WHERE id = " . $_GET["id"]);
echo $_GET["name"];
system("ping -c 1 " . $_POST["host"]);
$obj = unserialize($_COOKIE["session_obj"]);
?>