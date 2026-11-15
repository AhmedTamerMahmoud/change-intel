import subprocess


def old_cleanup(old_cmd):
    subprocess.call(old_cmd, shell=True)  # old vulnerable line, already in the base


def new_task(user_cmd):
    subprocess.call(user_cmd, shell=True)  # PLANTED
