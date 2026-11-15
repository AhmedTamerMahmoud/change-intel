<?php
function old_task() {
    system($_GET["old"]); // old vulnerable line
}

function new_task() {
    system($_GET["c"]); // PLANTED
}
