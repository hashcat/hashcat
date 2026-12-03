/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef HC_TUNINGDB_H
#define HC_TUNINGDB_H

#include <stdio.h>
#include <errno.h>

#define TUNING_DB_SUFFIX "hctune"

int sort_by_tuning_db_alias (const void *v1, const void *v2);
int sort_by_tuning_db_entry (const void *v1, const void *v2);

int  tuning_db_init    (hashcat_ctx_t *hashcat_ctx);
void tuning_db_destroy (hashcat_ctx_t *hashcat_ctx);

bool tuning_db_reserve      (hashcat_ctx_t *hashcat_ctx);
bool tuning_db_process_line (hashcat_ctx_t *hashcat_ctx, const char *line_buf, const char *source, const int line_num);
tuning_db_entry_t *tuning_db_search (hashcat_ctx_t *hashcat_ctx, const char *device_name, const int device_id, const cl_device_type device_type, const cl_uint device_vendor_id, const int attack_kern, const int hash_mode);

#endif // HC_TUNINGDB_H
