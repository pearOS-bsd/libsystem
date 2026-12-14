/* SPDX-License-Identifier: BSD-2-Clause: the feature flags interface is not open; every flag reads as off */
#ifndef PEAR_OS_FEATURE_PRIVATE_H
#define PEAR_OS_FEATURE_PRIVATE_H
#define os_feature_enabled(domain, feature) 0
#define os_feature_enabled_simple(domain, feature, def) (def)
#endif
