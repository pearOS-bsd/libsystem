// SPDX-License-Identifier: BSD-2-Clause
// The Objective-C classes of the objects: OS_object subclasses, so that retain and release work from C and ObjC.
#import <objc/NSObject.h>
#include <stdlib.h>
#include "trace.h"

__attribute__((visibility("default"))) @interface OS_object : NSObject
@end
__attribute__((visibility("default"))) @interface OS_os_log : OS_object
@end
@interface OS_os_log () @end
@implementation OS_os_log
@end

@interface OS_os_activity : OS_object
@end
@implementation OS_os_activity
@end

// the layouts are those of metric.c
struct metric_label { const void *isa; int ref, xref; void *data; unsigned long long len; void *full; };
@interface OS__os_metric : OS_object
@end
@implementation OS__os_metric
- (void)_dispose {
	struct { const void *isa; int ref, xref; void *group, *label, *dims; } *m = (void *)self;
	if (m->group) os_release(m->group);
	if (m->label) os_release(m->label);
	if (m->dims) os_release(m->dims);
}
@end
@interface OS_os_metric_label : OS_object
@end
@implementation OS_os_metric_label
- (void)_dispose { struct metric_label *l = (struct metric_label *)self; free(l->data); free(l->full); }
@end
@interface OS_os_metric_dimensions : OS_object
@end
@implementation OS_os_metric_dimensions
- (void)_dispose {
	struct { const void *isa; int ref, xref; unsigned char cap, count; void **labels; } *d = (void *)self;
	for (unsigned i = 0; i < d->count; i++) os_release(d->labels[i]);
	free(d->labels);
}
@end
@interface OS_os_metric_group : OS_object
@end
@implementation OS_os_metric_group
- (void)_dispose { struct { const void *isa; int ref, xref; void *log, *dims; } *g = (void *)self; if (g->dims) os_release(g->dims); }
@end
