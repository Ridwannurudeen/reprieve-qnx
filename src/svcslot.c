#include "svcslot.h"

#include <string.h>

reprieve_service_t *svc_find(reprieve_service_t *tab, unsigned n, pid_t pid, uint64_t start_time, svc_alive_fn alive) {
    for (unsigned i = 0; i < n; i++) {
        if (tab[i].pid == 0) {
            continue;
        }
        if (!alive(tab[i].pid, tab[i].start_time)) {
            memset(&tab[i], 0, sizeof(tab[i]));
            continue;
        }
        if (tab[i].pid == pid && tab[i].start_time == start_time) {
            return &tab[i];
        }
    }
    return NULL;
}

reprieve_service_t *svc_acquire(reprieve_service_t *tab, unsigned n, pid_t pid, uint64_t start_time, bool create,
                                svc_alive_fn alive) {
    reprieve_service_t *free_slot = NULL;
    for (unsigned i = 0; i < n; i++) {
        if (tab[i].pid == 0) {
            if (free_slot == NULL) {
                free_slot = &tab[i];
            }
            continue;
        }
        if (!alive(tab[i].pid, tab[i].start_time)) {
            memset(&tab[i], 0, sizeof(tab[i]));
            if (free_slot == NULL) {
                free_slot = &tab[i];
            }
            continue;
        }
        if (tab[i].pid == pid && tab[i].start_time == start_time) {
            return &tab[i];
        }
    }
    if (!create || pid == 0 || free_slot == NULL) {
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->pid = pid;
    free_slot->start_time = start_time;
    return free_slot;
}

unsigned svc_used(reprieve_service_t *tab, unsigned n, svc_alive_fn alive) {
    unsigned used = 0;
    for (unsigned i = 0; i < n; i++) {
        if (tab[i].pid == 0) {
            continue;
        }
        if (!alive(tab[i].pid, tab[i].start_time)) {
            memset(&tab[i], 0, sizeof(tab[i]));
            continue;
        }
        used++;
    }
    return used;
}
