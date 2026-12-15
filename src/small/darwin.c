/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * os_variant_*: the answers of a customer build of macOS (Apple's library reads the build's variant flags; a released system has no internal
 * diagnostics, no internal content, no factory content, and is not DarwinOS).  Only the calls that our libraries import are here.
 */
#include <stdbool.h>
bool os_variant_has_internal_diagnostics(const char *subsystem) { (void)subsystem; return false; }
bool os_variant_has_internal_content(const char *subsystem) { (void)subsystem; return false; }
bool os_variant_has_factory_content(const char *subsystem) { (void)subsystem; return false; }
bool os_variant_allows_internal_security_policies(const char *subsystem) { (void)subsystem; return false; }
bool os_variant_is_darwinos(const char *subsystem) { (void)subsystem; return false; }
bool os_variant_is_recovery(const char *subsystem) { (void)subsystem; return false; }
bool os_variant_uses_ephemeral_storage(const char *subsystem) { (void)subsystem; return false; }
