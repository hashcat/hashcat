#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Bitwarden server (ASP.NET Core Identity V3, prf 1, PBKDF2-HMAC-SHA256) and Vaultwarden. The shared
# code is in lib/bitwarden_server.py.

from lib import bitwarden_server
from lib.test_helpers import test_iteration_parameters

PRF = 1


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [1, 256],
      },
      'optimized': None,
      'combined_length': None,
      # The association attack needs the same pair of counts for every hash in a run.
      'association_parameters': [{"client_iter": (2, 4), "server_iter": (5, 8)}],
    },
    'reduced': {'parameters': {'iterations_max': 8}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def module_generate_hash(word, salt, iterations=None, iterations_max=None, client_iter=None, server_iter=None):
  return bitwarden_server.module_generate_hash(PRF, word, salt, iterations, iterations_max, client_iter, server_iter)


def module_verify_hash(line):
  return bitwarden_server.module_verify_hash(PRF, line)
