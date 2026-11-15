<?php
function old_task() {
    system($_GET["old"]); // old vulnerable line
}
