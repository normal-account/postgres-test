/*-------------------------------------------------------------------------
 * wait_event.h
 *	  Definitions related to wait event reporting
 *
 * Copyright (c) 2001-2024, PostgreSQL Global Development Group
 *
 * src/include/utils/wait_event.h
 * ----------
 */
#ifndef WAIT_EVENT_H
#define WAIT_EVENT_H


/* ----------
 * Wait Classes
 * ----------
 */
#define PG_WAIT_LWLOCK				0x01000000U
#define PG_WAIT_LOCK				0x03000000U
#define PG_WAIT_BUFFERPIN			0x04000000U
#define PG_WAIT_ACTIVITY			0x05000000U
#define PG_WAIT_CLIENT				0x06000000U
#define PG_WAIT_EXTENSION			0x07000000U
#define PG_WAIT_IPC					0x08000000U
#define PG_WAIT_TIMEOUT				0x09000000U
#define PG_WAIT_IO					0x0A000000U
#define PG_WAIT_INJECTIONPOINT		0x0B000000U

// enums for wait events
#include "utils/wait_event_types.h"
#include "utils/elog.h"
#include "miscadmin.h"
#include "storage/proc.h"
#include "storage/procsignal.h"
#include "utils/backend_status.h"

extern const char *pgstat_get_wait_event(uint32 wait_event_info);
extern const char *pgstat_get_wait_event_type(uint32 wait_event_info);
static inline void pgstat_report_wait_start(uint32 wait_event_info);
static inline void postgres_bpf_record_wait_start(uint32 wait_event_info, volatile void* lock, uint8_t type);
static inline void postgres_bpf_record_relation_wait_start(const LOCKTAG *locktag,
														   LOCKMODE lockmode,
														   int32 owner_pid);
static inline void postgres_bpf_record_relation_wait_end(const LOCKTAG *locktag,
														 LOCKMODE lockmode);
static inline void postgres_bpf_record_relation_acquire(const LOCKTAG *locktag,
														LOCKMODE lockmode);
static inline void postgres_bpf_record_relation_release(const LOCKTAG *locktag,
														LOCKMODE lockmode);
static inline void postgres_bpf_record_acquire(volatile void* lock, bool success);
static inline void postgres_bpf_record_release(volatile void* lock, bool success);
static inline void pgstat_report_wait_end(void);
extern void pgstat_set_wait_event_storage(uint32 *wait_event_info);
extern void pgstat_reset_wait_event_storage(void);

extern PGDLLIMPORT uint32 *my_wait_event_info;


/*
 * Wait Events - Extension, InjectionPoint
 *
 * Use InjectionPoint when the server process is waiting in an injection
 * point.  Use Extension for other cases of the server process waiting for
 * some condition defined by an extension module.
 *
 * Extensions can define their own wait events in these categories.  They
 * should call one of these functions with a wait event string.  If the wait
 * event associated to a string is already allocated, it returns the wait
 * event information to use.  If not, it gets one wait event ID allocated from
 * a shared counter, associates the string to the ID in the shared dynamic
 * hash and returns the wait event information.
 *
 * The ID retrieved can be used with pgstat_report_wait_start() or equivalent.
 */
extern uint32 WaitEventExtensionNew(const char *wait_event_name);
extern uint32 WaitEventInjectionPointNew(const char *wait_event_name);

extern void WaitEventCustomShmemInit(void);
extern Size WaitEventCustomShmemSize(void);
extern char **GetWaitEventCustomNames(uint32 classId, int *nwaitevents);

extern void postgres_bpf_record_wait(uint32 wait_event_info, volatile void* lock, int is_start, int is_acquire_event, uint8_t type);
extern void postgres_bpf_record_wait_with_owner(uint32 wait_event_info, uint64 lock, int is_start,
												int is_acquire_event, uint8_t type, int32 owner_pid);
extern void init_bpf_ringbuf(void);
extern struct user_ring_buffer *pg_rb_manager;
extern void *bpf_rb_mem;
/* ----------
 * pgstat_report_wait_start() -
 *
 *	Called from places where server process needs to wait.  This is called
 *	to report wait event information.  The wait information is stored
 *	as 4-bytes where first byte represents the wait event class (type of
 *	wait, for different types of wait, refer WaitClass) and the next
 *	3-bytes represent the actual wait event.  Currently 2-bytes are used
 *	for wait event which is sufficient for current usage, 1-byte is
 *	reserved for future usage.
 *
 *	Historically we used to make this reporting conditional on
 *	pgstat_track_activities, but the check for that seems to add more cost
 *	than it saves.
 *
 *	my_wait_event_info initially points to local memory, making it safe to
 *	call this before MyProc has been initialized.
 * ----------
 */
static inline void
pgstat_report_wait_start(uint32 wait_event_info)
{
	/*
	 * Since this is a four-byte field which is always read and written as
	 * four-bytes, updates are atomic.
	 */
	*(volatile uint32 *) my_wait_event_info = wait_event_info;
}

static inline void
postgres_bpf_record_wait_start(uint32 wait_event_info, volatile void* lock, uint8_t type)
{

#ifdef ENABLE_SPINLOCK_OWNER_TRACKING
	if (MyBackendType != B_BACKEND) {
        return; 
    }

	if (unlikely(pg_rb_manager == NULL)) {
        elog(LOG, "Attempting to initialize BPF ringbuf...");
        init_bpf_ringbuf();
        if (pg_rb_manager) {
            elog(LOG, "BPF ringbuf initialized successfully!");
        } else {
            elog(WARNING, "Failed to initialize BPF ringbuf (map not found?)");
        }
    }

    if (likely(pg_rb_manager != NULL)) {
       postgres_bpf_record_wait(wait_event_info, lock, 1, 0, type);
    }
#endif
}

static inline uint64
postgres_bpf_relation_lock_key(const LOCKTAG *locktag)
{
	return ((uint64) locktag->locktag_field1 << 32) | locktag->locktag_field2;
}

static inline void
postgres_bpf_record_relation_event(const LOCKTAG *locktag, LOCKMODE lockmode,
								   int is_start, int is_acquire_event,
								   int32 owner_pid)
{
#ifdef ENABLE_SPINLOCK_OWNER_TRACKING
	if (locktag->locktag_lockmethodid != DEFAULT_LOCKMETHOD ||
		locktag->locktag_type != LOCKTAG_RELATION)
		return;

	if (MyBackendType != B_BACKEND)
		return;

	if (unlikely(pg_rb_manager == NULL) && !is_start)
		return;

	if (unlikely(pg_rb_manager == NULL))
	{
		elog(LOG, "Attempting to initialize BPF ringbuf...");
		init_bpf_ringbuf();
		if (pg_rb_manager)
			elog(LOG, "BPF ringbuf initialized successfully!");
		else
			elog(WARNING, "Failed to initialize BPF ringbuf (map not found?)");
	}

	if (likely(pg_rb_manager != NULL))
		postgres_bpf_record_wait_with_owner(PG_WAIT_LOCK | LOCKTAG_RELATION,
											postgres_bpf_relation_lock_key(locktag),
											is_start, is_acquire_event,
											(uint8_t) lockmode, owner_pid);
#endif
}

static inline void
postgres_bpf_record_relation_wait_start(const LOCKTAG *locktag,
										LOCKMODE lockmode,
										int32 owner_pid)
{
	postgres_bpf_record_relation_event(locktag, lockmode, 1, 0, owner_pid);
}

static inline void
postgres_bpf_record_relation_wait_end(const LOCKTAG *locktag, LOCKMODE lockmode)
{
	postgres_bpf_record_relation_event(locktag, lockmode, 0, 0, 0);
}

static inline void
postgres_bpf_record_relation_acquire(const LOCKTAG *locktag, LOCKMODE lockmode)
{
	postgres_bpf_record_relation_event(locktag, lockmode, 1, 1, 0);
}

static inline void
postgres_bpf_record_relation_release(const LOCKTAG *locktag, LOCKMODE lockmode)
{
	postgres_bpf_record_relation_event(locktag, lockmode, 0, 1, 0);
}

static inline void postgres_bpf_record_acquire(volatile void* lock, bool success)
{

#ifdef ENABLE_SPINLOCK_OWNER_TRACKING
	if (MyBackendType != B_BACKEND) {
        return; 
    }

	if (unlikely(pg_rb_manager == NULL)) {
        elog(LOG, "Attempting to initialize BPF ringbuf...");
        init_bpf_ringbuf();
        if (pg_rb_manager) {
            elog(LOG, "BPF ringbuf initialized successfully!");
        } else {
            elog(WARNING, "Failed to initialize BPF ringbuf (map not found?)");
        }
    }

    if (likely(pg_rb_manager != NULL)) {
       postgres_bpf_record_wait(WAIT_EVENT_SPIN_DELAY, lock, 1, 1, (uint8_t)success);
    }
#endif
}

static inline void postgres_bpf_record_release(volatile void* lock, bool success)
{
#ifdef ENABLE_SPINLOCK_OWNER_TRACKING
    if (likely(pg_rb_manager != NULL)) {
       postgres_bpf_record_wait(WAIT_EVENT_SPIN_DELAY, lock, 0, 1, (uint8_t)success);
    }
#endif
}

/* ----------
 * pgstat_report_wait_end() -
 *
 *	Called to report end of a wait.
 * ----------
 */
static inline void
pgstat_report_wait_end(void)
{
#ifdef ENABLE_SPINLOCK_OWNER_TRACKING
    if (likely(pg_rb_manager != NULL)) {
		postgres_bpf_record_wait(*my_wait_event_info, NULL, 0, 0, 0);
	}
#endif

	/* see pgstat_report_wait_start() */
	*(volatile uint32 *) my_wait_event_info = 0;

}

#endif							/* WAIT_EVENT_H */
