import subprocess


def old_cleanup(old_cmd):
    subprocess.call(old_cmd, shell=True)  # old vulnerable line, already in the base
