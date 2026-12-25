/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The test seams of libsystem_containermanager: tables of the functions the library uses, a pointer to the table in use, and the calls that put
 * another table there or the default one back.  The order of the entries is the one of the tables of macOS 26.7.2.  Not yet: the container seam,
 * and nothing in this library calls through these tables (Apple's containermanagerd tests are what replaces them).
 */
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
typedef void (*fn)(void);
extern void f_dispatch_retain(void) __asm("_dispatch_retain") __attribute__((weak_import));
extern void f_dispatch_release(void) __asm("_dispatch_release") __attribute__((weak_import));
extern void f_dispatch_assert_queue_not(void) __asm("_dispatch_assert_queue_not") __attribute__((weak_import));
extern void f_dispatch_barrier_sync(void) __asm("_dispatch_barrier_sync") __attribute__((weak_import));
extern void f_dispatch_queue_create(void) __asm("_dispatch_queue_create") __attribute__((weak_import));
extern void f_dispatch_queue_attr_make_with_autorelease_frequency(void) __asm("_dispatch_queue_attr_make_with_autorelease_frequency") __attribute__((weak_import));
extern void f_acl_add_flag_np(void) __asm("_acl_add_flag_np") __attribute__((weak_import));
extern void f_acl_add_perm(void) __asm("_acl_add_perm") __attribute__((weak_import));
extern void f_acl_create_entry(void) __asm("_acl_create_entry") __attribute__((weak_import));
extern void f_acl_delete_perm(void) __asm("_acl_delete_perm") __attribute__((weak_import));
extern void f_acl_free(void) __asm("_acl_free") __attribute__((weak_import));
extern void f_acl_get_entry(void) __asm("_acl_get_entry") __attribute__((weak_import));
extern void f_acl_get_file(void) __asm("_acl_get_file") __attribute__((weak_import));
extern void f_acl_get_flagset_np(void) __asm("_acl_get_flagset_np") __attribute__((weak_import));
extern void f_acl_get_permset(void) __asm("_acl_get_permset") __attribute__((weak_import));
extern void f_acl_get_tag_type(void) __asm("_acl_get_tag_type") __attribute__((weak_import));
extern void f_acl_init(void) __asm("_acl_init") __attribute__((weak_import));
extern void f_acl_set_file(void) __asm("_acl_set_file") __attribute__((weak_import));
extern void f_acl_set_flagset_np(void) __asm("_acl_set_flagset_np") __attribute__((weak_import));
extern void f_acl_set_permset(void) __asm("_acl_set_permset") __attribute__((weak_import));
extern void f_acl_set_qualifier(void) __asm("_acl_set_qualifier") __attribute__((weak_import));
extern void f_acl_set_tag_type(void) __asm("_acl_set_tag_type") __attribute__((weak_import));
extern void f_acl_to_text(void) __asm("_acl_to_text") __attribute__((weak_import));
extern void f_chmod(void) __asm("_chmod") __attribute__((weak_import));
extern void f_chown(void) __asm("_chown") __attribute__((weak_import));
extern void f_close(void) __asm("_close") __attribute__((weak_import));
extern void f_closedir(void) __asm("_closedir") __attribute__((weak_import));
extern void f_copyfile(void) __asm("_copyfile") __attribute__((weak_import));
extern void f_dirfd(void) __asm("_dirfd") __attribute__((weak_import));
extern void f_dirstat_np(void) __asm("_dirstat_np") __attribute__((weak_import));
extern void f_dup(void) __asm("_dup") __attribute__((weak_import));
extern void f_fchflags(void) __asm("_fchflags") __attribute__((weak_import));
extern void f_fchmod(void) __asm("_fchmod") __attribute__((weak_import));
extern void f_fchmodx_np(void) __asm("_fchmodx_np") __attribute__((weak_import));
extern void f_fchown(void) __asm("_fchown") __attribute__((weak_import));
extern void f_fcntl(void) __asm("_fcntl") __attribute__((weak_import));
extern void f_fdopendir_INODE64(void) __asm("_fdopendir$INODE64") __attribute__((weak_import));
extern void f_fflagstostr(void) __asm("_fflagstostr") __attribute__((weak_import));
extern void f_fgetattrlist(void) __asm("_fgetattrlist") __attribute__((weak_import));
extern void f_fgetxattr(void) __asm("_fgetxattr") __attribute__((weak_import));
extern void f_filesec_free(void) __asm("_filesec_free") __attribute__((weak_import));
extern void f_filesec_get_property(void) __asm("_filesec_get_property") __attribute__((weak_import));
extern void f_filesec_init(void) __asm("_filesec_init") __attribute__((weak_import));
extern void f_filesec_set_property(void) __asm("_filesec_set_property") __attribute__((weak_import));
extern void f_fremovexattr(void) __asm("_fremovexattr") __attribute__((weak_import));
extern void f_fsctl(void) __asm("_fsctl") __attribute__((weak_import));
extern void f_fsetattrlist(void) __asm("_fsetattrlist") __attribute__((weak_import));
extern void f_fsetxattr(void) __asm("_fsetxattr") __attribute__((weak_import));
extern void f_fstat_INODE64(void) __asm("_fstat$INODE64") __attribute__((weak_import));
extern void f_fstatat_INODE64(void) __asm("_fstatat$INODE64") __attribute__((weak_import));
extern void f_fstatfs_INODE64(void) __asm("_fstatfs$INODE64") __attribute__((weak_import));
extern void f_fstatx_np_INODE64(void) __asm("_fstatx_np$INODE64") __attribute__((weak_import));
extern void f_fsync(void) __asm("_fsync") __attribute__((weak_import));
extern void f_fts_close_INODE64(void) __asm("_fts_close$INODE64") __attribute__((weak_import));
extern void f_fts_open_INODE64(void) __asm("_fts_open$INODE64") __attribute__((weak_import));
extern void f_fts_read_INODE64(void) __asm("_fts_read$INODE64") __attribute__((weak_import));
extern void f___getattrlist(void) __asm("___getattrlist") __attribute__((weak_import));
extern void f_getattrlistat(void) __asm("_getattrlistat") __attribute__((weak_import));
extern void f_getattrlistbulk(void) __asm("_getattrlistbulk") __attribute__((weak_import));
extern void f_lchflags(void) __asm("_lchflags") __attribute__((weak_import));
extern void f_lchmod(void) __asm("_lchmod") __attribute__((weak_import));
extern void f___lchown(void) __asm("___lchown") __attribute__((weak_import));
extern void f___lseek(void) __asm("___lseek") __attribute__((weak_import));
extern void f_lstat_INODE64(void) __asm("_lstat$INODE64") __attribute__((weak_import));
extern void f_mkdir(void) __asm("_mkdir") __attribute__((weak_import));
extern void f_mkdirat(void) __asm("_mkdirat") __attribute__((weak_import));
extern void f_mkdtemp(void) __asm("_mkdtemp") __attribute__((weak_import));
extern void f_mkpath_np(void) __asm("_mkpath_np") __attribute__((weak_import));
extern void f_mkstemp(void) __asm("_mkstemp") __attribute__((weak_import));
extern void f_open(void) __asm("_open") __attribute__((weak_import));
extern void f_open_dprotected_np(void) __asm("_open_dprotected_np") __attribute__((weak_import));
extern void f_openat(void) __asm("_openat") __attribute__((weak_import));
extern void f_openat_dprotected_np(void) __asm("_openat_dprotected_np") __attribute__((weak_import));
extern void f_opendir_INODE64(void) __asm("_opendir$INODE64") __attribute__((weak_import));
extern void f_pread(void) __asm("_pread") __attribute__((weak_import));
extern void f_read(void) __asm("_read") __attribute__((weak_import));
extern void f_readdir_INODE64(void) __asm("_readdir$INODE64") __attribute__((weak_import));
extern void f_readlink(void) __asm("_readlink") __attribute__((weak_import));
extern void f_removefile(void) __asm("_removefile") __attribute__((weak_import));
extern void f_removefile_state_alloc(void) __asm("_removefile_state_alloc") __attribute__((weak_import));
extern void f_removefile_state_free(void) __asm("_removefile_state_free") __attribute__((weak_import));
extern void f_removefile_state_get(void) __asm("_removefile_state_get") __attribute__((weak_import));
extern void f_removefile_state_set(void) __asm("_removefile_state_set") __attribute__((weak_import));
extern void f_removexattr(void) __asm("_removexattr") __attribute__((weak_import));
extern void f_rename(void) __asm("_rename") __attribute__((weak_import));
extern void f_renamex_np(void) __asm("_renamex_np") __attribute__((weak_import));
extern void f___setattrlist(void) __asm("___setattrlist") __attribute__((weak_import));
extern void f_setattrlistat(void) __asm("_setattrlistat") __attribute__((weak_import));
extern void f_stat_INODE64(void) __asm("_stat$INODE64") __attribute__((weak_import));
extern void f_statfs_INODE64(void) __asm("_statfs$INODE64") __attribute__((weak_import));
extern void f_symlink(void) __asm("_symlink") __attribute__((weak_import));
extern void f_umask(void) __asm("_umask") __attribute__((weak_import));
extern void f_unlink(void) __asm("_unlink") __attribute__((weak_import));
extern void f_write(void) __asm("_write") __attribute__((weak_import));
extern void f_writev(void) __asm("_writev") __attribute__((weak_import));
extern void f_notify_cancel(void) __asm("_notify_cancel") __attribute__((weak_import));
extern void f_notify_check(void) __asm("_notify_check") __attribute__((weak_import));
extern void f_notify_post(void) __asm("_notify_post") __attribute__((weak_import));
extern void f_notify_register_check(void) __asm("_notify_register_check") __attribute__((weak_import));
extern void f_notify_register_dispatch(void) __asm("_notify_register_dispatch") __attribute__((weak_import));
extern void f_notify_get_state(void) __asm("_notify_get_state") __attribute__((weak_import));
extern void f_notify_set_state(void) __asm("_notify_set_state") __attribute__((weak_import));
extern void f_geteuid(void) __asm("_geteuid") __attribute__((weak_import));
extern void f_getegid(void) __asm("_getegid") __attribute__((weak_import));
extern void f_getgid(void) __asm("_getgid") __attribute__((weak_import));
extern void f_getpwnam_r(void) __asm("_getpwnam_r") __attribute__((weak_import));
extern void f_getpwuid_r(void) __asm("_getpwuid_r") __attribute__((weak_import));
extern void f_getuid(void) __asm("_getuid") __attribute__((weak_import));
extern void f_sysconf(void) __asm("_sysconf") __attribute__((weak_import));
extern void f__qtn_error(void) __asm("__qtn_error") __attribute__((weak_import));
extern void f__qtn_file_alloc(void) __asm("__qtn_file_alloc") __attribute__((weak_import));
extern void f__qtn_file_free(void) __asm("__qtn_file_free") __attribute__((weak_import));
extern void f__qtn_file_get_flags(void) __asm("__qtn_file_get_flags") __attribute__((weak_import));
extern void f__qtn_file_set_flags(void) __asm("__qtn_file_set_flags") __attribute__((weak_import));
extern void f__qtn_file_init(void) __asm("__qtn_file_init") __attribute__((weak_import));
extern void f__qtn_file_init_with_path(void) __asm("__qtn_file_init_with_path") __attribute__((weak_import));
extern void f__qtn_file_apply_to_path(void) __asm("__qtn_file_apply_to_path") __attribute__((weak_import));
extern void f__qtn_file_set_identifier(void) __asm("__qtn_file_set_identifier") __attribute__((weak_import));
extern void f__qtn_file_set_metadata(void) __asm("__qtn_file_set_metadata") __attribute__((weak_import));
extern void f__qtn_file_set_timestamp(void) __asm("__qtn_file_set_timestamp") __attribute__((weak_import));
extern void f_sandbox_check_protected_app_container(void) __asm("_sandbox_check_protected_app_container") __attribute__((weak_import));
extern void f_sandbox_container_path_for_pid(void) __asm("_sandbox_container_path_for_pid") __attribute__((weak_import));
extern void f_sandbox_container_path_for_audit_token(void) __asm("_sandbox_container_path_for_audit_token") __attribute__((weak_import));
extern void f_sandbox_extension_consume(void) __asm("_sandbox_extension_consume") __attribute__((weak_import));
extern void f_sandbox_extension_issue_file(void) __asm("_sandbox_extension_issue_file") __attribute__((weak_import));
extern void f_sandbox_extension_issue_file_to_process(void) __asm("_sandbox_extension_issue_file_to_process") __attribute__((weak_import));
extern void f_sandbox_extension_release(void) __asm("_sandbox_extension_release") __attribute__((weak_import));
extern void f_sandbox_get_container_expected(void) __asm("_sandbox_get_container_expected") __attribute__((weak_import));
extern void f_sandbox_register_app_container(void) __asm("_sandbox_register_app_container") __attribute__((weak_import));
extern void f_sandbox_set_container_path_for_audit_token(void) __asm("_sandbox_set_container_path_for_audit_token") __attribute__((weak_import));

struct dispatch_seam { fn f[6]; };
EXPORT struct dispatch_seam CMDISPATCHSEAM_DEFAULT = { {
    f_dispatch_retain, f_dispatch_release, f_dispatch_assert_queue_not, f_dispatch_barrier_sync, f_dispatch_queue_create, f_dispatch_queue_attr_make_with_autorelease_frequency } };
static struct dispatch_seam dispatch_custom;
EXPORT struct dispatch_seam *gCMDispatchSeam = &CMDISPATCHSEAM_DEFAULT;
EXPORT void container_seam_dispatch_set_common(struct dispatch_seam s) { dispatch_custom = s; gCMDispatchSeam = &dispatch_custom; }
EXPORT void container_seam_dispatch_reset(void) { gCMDispatchSeam = &CMDISPATCHSEAM_DEFAULT; }

struct fs_seam { fn f[90]; };
EXPORT struct fs_seam CMFSSEAM_DEFAULT = { {
    f_acl_add_flag_np, f_acl_add_perm, f_acl_create_entry, f_acl_delete_perm, f_acl_free, f_acl_get_entry,
    f_acl_get_file, f_acl_get_flagset_np, f_acl_get_permset, f_acl_get_tag_type, f_acl_init, f_acl_set_file,
    f_acl_set_flagset_np, f_acl_set_permset, f_acl_set_qualifier, f_acl_set_tag_type, f_acl_to_text, f_chmod,
    f_chown, f_close, f_closedir, f_copyfile, f_dirfd, f_dirstat_np,
    f_dup, f_fchflags, f_fchmod, f_fchmodx_np, f_fchown, f_fcntl,
    f_fdopendir_INODE64, f_fflagstostr, f_fgetattrlist, f_fgetxattr, f_filesec_free, f_filesec_get_property,
    f_filesec_init, f_filesec_set_property, f_fremovexattr, f_fsctl, f_fsetattrlist, f_fsetxattr,
    f_fstat_INODE64, f_fstatat_INODE64, f_fstatfs_INODE64, f_fstatx_np_INODE64, f_fsync, f_fts_close_INODE64,
    f_fts_open_INODE64, f_fts_read_INODE64, f___getattrlist, f_getattrlistat, f_getattrlistbulk, f_lchflags,
    f_lchmod, f___lchown, f___lseek, f_lstat_INODE64, f_mkdir, f_mkdirat,
    f_mkdtemp, f_mkpath_np, f_mkstemp, NULL, f_open, f_open_dprotected_np,
    f_openat, f_openat_dprotected_np, f_opendir_INODE64, f_pread, f_read, f_readdir_INODE64,
    f_readlink, f_removefile, f_removefile_state_alloc, f_removefile_state_free, f_removefile_state_get, f_removefile_state_set,
    f_removexattr, f_rename, f_renamex_np, f___setattrlist, f_setattrlistat, f_stat_INODE64,
    f_statfs_INODE64, f_symlink, f_umask, f_unlink, f_write, f_writev } };
static struct fs_seam fs_custom;
EXPORT struct fs_seam *gCMFSSeam = &CMFSSEAM_DEFAULT;
EXPORT void container_seam_fs_set_common(struct fs_seam s) { fs_custom = s; gCMFSSeam = &fs_custom; }
EXPORT void container_seam_fs_reset(void) { gCMFSSeam = &CMFSSEAM_DEFAULT; }

struct notify_seam { fn f[7]; };
EXPORT struct notify_seam CMNOTIFYSEAM_DEFAULT = { {
    f_notify_cancel, f_notify_check, f_notify_post, f_notify_register_check, f_notify_register_dispatch, f_notify_get_state,
    f_notify_set_state } };
static struct notify_seam notify_custom;
EXPORT struct notify_seam *gCMNotifySeam = &CMNOTIFYSEAM_DEFAULT;
EXPORT void container_seam_notify_set_common(struct notify_seam s) { notify_custom = s; gCMNotifySeam = &notify_custom; }
EXPORT void container_seam_notify_reset(void) { gCMNotifySeam = &CMNOTIFYSEAM_DEFAULT; }

struct pwd_seam { fn f[7]; };
EXPORT struct pwd_seam CMPWDSEAM_DEFAULT = { {
    f_geteuid, f_getegid, f_getgid, f_getpwnam_r, f_getpwuid_r, f_getuid,
    f_sysconf } };
static struct pwd_seam pwd_custom;
EXPORT struct pwd_seam *gCMPWDSeam = &CMPWDSEAM_DEFAULT;
EXPORT void container_seam_pwd_set_common(struct pwd_seam s) { pwd_custom = s; gCMPWDSeam = &pwd_custom; }
EXPORT void container_seam_pwd_reset(void) { gCMPWDSeam = &CMPWDSEAM_DEFAULT; }

struct quarantine_seam { fn f[11]; };
EXPORT struct quarantine_seam CMQUARANTINESEAM_DEFAULT = { {
    f__qtn_error, f__qtn_file_alloc, f__qtn_file_free, f__qtn_file_get_flags, f__qtn_file_set_flags, f__qtn_file_init,
    f__qtn_file_init_with_path, f__qtn_file_apply_to_path, f__qtn_file_set_identifier, f__qtn_file_set_metadata, f__qtn_file_set_timestamp } };
static struct quarantine_seam quarantine_custom;
EXPORT struct quarantine_seam *gCMQuarantineSeam = &CMQUARANTINESEAM_DEFAULT;
EXPORT void container_seam_quarantine_set_common(struct quarantine_seam s) { quarantine_custom = s; gCMQuarantineSeam = &quarantine_custom; }
EXPORT void container_seam_quarantine_reset(void) { gCMQuarantineSeam = &CMQUARANTINESEAM_DEFAULT; }

struct sandbox_seam { fn f[10]; };
EXPORT struct sandbox_seam CMSANDBOXSEAM_DEFAULT = { {
    f_sandbox_check_protected_app_container, f_sandbox_container_path_for_pid, f_sandbox_container_path_for_audit_token, f_sandbox_extension_consume, f_sandbox_extension_issue_file, f_sandbox_extension_issue_file_to_process,
    f_sandbox_extension_release, f_sandbox_get_container_expected, f_sandbox_register_app_container, f_sandbox_set_container_path_for_audit_token } };
static struct sandbox_seam sandbox_custom;
EXPORT struct sandbox_seam *gCMSandboxSeam = &CMSANDBOXSEAM_DEFAULT;
EXPORT void container_seam_sandbox_set_common(struct sandbox_seam s) { sandbox_custom = s; gCMSandboxSeam = &sandbox_custom; }
EXPORT void container_seam_sandbox_reset(void) { gCMSandboxSeam = &CMSANDBOXSEAM_DEFAULT; }

/* the one function not every system has is looked up when asked for */
static void
load_lazy(void)
{
	CMFSSEAM_DEFAULT.f[63] = (fn)dlsym(RTLD_DEFAULT, "mkstemp_dprotected_np");
}

EXPORT void
container_seam_fs_ensure_lazy_loaded(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;

	pthread_once(&once, load_lazy);
}
