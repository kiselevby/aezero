"""Error type carrying an AEZERO reason code. Messages never contain secrets."""


class AezError(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail

    def __str__(self):
        return self.code
