from django.contrib.auth.hashers import ScryptPasswordHasher


class FastScrypt(ScryptPasswordHasher):
    work_factor = 2
    parallelism = 1
