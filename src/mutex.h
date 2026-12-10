#ifndef MUTEX_H
#define MUTEX_H

#include "pxc.h"

#ifdef _WIN32
typedef CRITICAL_SECTION pxc_mutex_t;
# define MUTEX_LOCK(x) EnterCriticalSection(x)
# define MUTEX_UNLOCK(x) LeaveCriticalSection(x)
# define MUTEX_INIT(x) InitializeCriticalSection(x)
# define MUTEX_DESTROY(x) DeleteCriticalSection(x)
#else
#include <pthread.h>
typedef pthread_mutex_t pxc_mutex_t;
# define MUTEX_LOCK(x) pthread_mutex_lock(x)
# define MUTEX_UNLOCK(x) pthread_mutex_unlock(x)
# define MUTEX_INIT(x) pthread_mutex_init(x, NULL)
# define MUTEX_DESTROY(x) pthread_mutex_destroy(x)
#endif

#endif
