import subprocess


def examples(name):
    # ruleid: shell-true
    subprocess.run("ls " + name, shell=True)
    # ok: shell-true
    subprocess.run(["ls", name])
