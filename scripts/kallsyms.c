/* Generate assembler source containing symbol information
 *
 * Copyright 2002       by Kai Germaschewski
 *
 * This software may be used and distributed according to the terms
 * of the GNU General Public License, incorporated herein by reference.
 *
 * Usage: nm -n vmlinux | scripts/kallsyms [--all-symbols] > symbols.S
 *
 *      Table compression uses all the unused char codes on the symbols and
 *  maps these to the most used substrings (tokens). For instance, it might
 *  map char code 0xF7 to represent "write_" and then in every symbol where
 *  "write_" appears it can be replaced by 0xF7, saving 5 bytes.
 *      The used codes themselves are also placed in the table so that the
 *  decompresion can work without "special cases".
 *      Applied to kernel symbols, this usually produces a compression ratio
 *  of about 50%.
 *
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof(arr[0]))
#endif

#define KSYM_NAME_LEN		128

struct sym_entry {
	unsigned long long addr;
	unsigned int len;
	unsigned int start_pos;
	unsigned char *sym;
};

struct addr_range {
	const char *start_sym, *end_sym;
	unsigned long long start, end;
};

static unsigned long long _text;
static struct addr_range text_ranges[] = {
	{ "_stext",     "_etext"     },
	{ "_sinittext", "_einittext" },
	{ "_stext_l1",  "_etext_l1"  },	/* Blackfin on-chip L1 inst SRAM */
	{ "_stext_l2",  "_etext_l2"  },	/* Blackfin on-chip L2 SRAM */
};
#define text_range_text     (&text_ranges[0])
#define text_range_inittext (&text_ranges[1])

static struct addr_range percpu_range = {
	"__per_cpu_start", "__per_cpu_end", -1ULL, 0
};

static struct sym_entry *table;
static unsigned int table_size, table_cnt;
static int all_symbols = 0;
static int absolute_percpu = 0;
static char symbol_prefix_char = '\0';
static unsigned long long kernel_start_addr = 0;

int token_profit[0x10000];

/* the table that holds the result of the compression */
unsigned char best_table[256][2];
unsigned char best_table_len[256];


static int ksu_susfs_symbol_hide;

static void usage(void)
{
	fprintf(stderr, "Usage: kallsyms [--all-symbols] "
			"[--symbol-prefix=<prefix char>] "
			"[--page-offset=<CONFIG_PAGE_OFFSET>] "
			"[--ksu-susfs-symbol-hide] < in.map > out.S\n");
	exit(1);
}

/*
 * This ignores the intensely annoying "mapping symbols" found
 * in ARM ELF files: $a, $t and $d.
 */
static inline int is_arm_mapping_symbol(const char *str)
{
	return str[0] == '$' && strchr("axtd", str[1])
	       && (str[2] == '\0' || str[2] == '.');
}

static int check_symbol_range(const char *sym, unsigned long long addr,
			      struct addr_range *ranges, int entries)
{
	size_t i;
	struct addr_range *ar;

	for (i = 0; i < entries; ++i) {
		ar = &ranges[i];

		if (strcmp(sym, ar->start_sym) == 0) {
			ar->start = addr;
			return 0;
		} else if (strcmp(sym, ar->end_sym) == 0) {
			ar->end = addr;
			return 0;
		}
	}

	return 1;
}

static int read_symbol(FILE *in, struct sym_entry *s)
{
	char str[500];
	char *sym, stype;
	int rc;

	rc = fscanf(in, "%llx %c %499s\n", &s->addr, &stype, str);
	if (rc != 3) {
		if (rc != EOF && fgets(str, 500, in) == NULL)
			fprintf(stderr, "Read error or end of file.\n");
		return -1;
	}
	if (strlen(str) > KSYM_NAME_LEN) {
		fprintf(stderr, "Symbol %s too long for kallsyms (%zu vs %d).\n"
				"Please increase KSYM_NAME_LEN both in kernel and kallsyms.c\n",
			str, strlen(str), KSYM_NAME_LEN);
		return -1;
	}

	sym = str;
	/* skip prefix char */
	if (symbol_prefix_char && str[0] == symbol_prefix_char)
		sym++;

	/* Ignore most absolute/undefined (?) symbols. */
	if (strcmp(sym, "_text") == 0)
		_text = s->addr;
	else if (check_symbol_range(sym, s->addr, text_ranges,
				    ARRAY_SIZE(text_ranges)) == 0)
		/* nothing to do */;
	else if (toupper(stype) == 'A')
	{
		/* Keep these useful absolute symbols */
		if (strcmp(sym, "__kernel_syscall_via_break") &&
		    strcmp(sym, "__kernel_syscall_via_epc") &&
		    strcmp(sym, "__kernel_sigtramp") &&
		    strcmp(sym, "__gp"))
			return -1;

	}
	else if (toupper(stype) == 'U' ||
		 is_arm_mapping_symbol(sym))
		return -1;
	/* exclude also MIPS ELF local symbols ($L123 instead of .L123) */
	else if (str[0] == '$')
		return -1;
	/* exclude debugging symbols */
	else if (stype == 'N')
		return -1;
	/* exclude s390 kasan local symbols */
	else if (!strncmp(sym, ".LASANPC", 8))
		return -1;

	/* include the type field in the symbol name, so that it gets
	 * compressed together */
	s->len = strlen(str) + 1;
	s->sym = malloc(s->len + 1);
	if (!s->sym) {
		fprintf(stderr, "kallsyms failure: "
			"unable to allocate required amount of memory\n");
		exit(EXIT_FAILURE);
	}
	strcpy((char *)s->sym + 1, str);
	s->sym[0] = stype;

	/* Record if we've found __per_cpu_start/end. */
	check_symbol_range(sym, s->addr, &percpu_range, 1);

	return 0;
}

static int symbol_in_range(struct sym_entry *s, struct addr_range *ranges,
			   int entries)
{
	size_t i;
	struct addr_range *ar;

	for (i = 0; i < entries; ++i) {
		ar = &ranges[i];

		if (s->addr >= ar->start && s->addr <= ar->end)
			return 1;
	}

	return 0;
}

static int symbol_valid(struct sym_entry *s)
{
	/* KernelSU / susfs symbols, will be removed in compile time when the feature is enabled. */
	static const char * const ksu_susfs_prefixes[] = {
		"__initcall__kmod_kernelsu__355_187_kernelsu_init6",
		"__kcfi_typeid_allowed_for_su",
		"__kcfi_typeid_always_allow",
		"__kcfi_typeid_apply_kernelsu_rules",
		"__kcfi_typeid_delayed_work_timer_fn",
		"__kcfi_typeid_escape_to_root_for_adb_root",
		"__kcfi_typeid_getenforce",
		"__kcfi_typeid_is_ksu_domain",
		"__kcfi_typeid_ksu_init_symbol_resolver",
		"__kcfi_typeid_ksu_ksud_exit",
		"__kcfi_typeid_ksu_ksud_init",
		"__kcfi_typeid_ksu_persistent_allow_list",
		"__kcfi_typeid_ksu_selinux_hide_drop_backup_if_unused",
		"__kcfi_typeid_ksu_selinux_hide_exit",
		"__kcfi_typeid_ksu_selinux_hide_handle_post_fs_data",
		"__kcfi_typeid_ksu_selinux_hide_handle_second_stage",
		"__kcfi_typeid_ksu_selinux_hide_init",
		"__kcfi_typeid_ksu_throne_tracker_exit",
		"__kcfi_typeid_ksu_throne_tracker_init",
		"__kcfi_typeid_ksu_uid_policy_get_event_fd",
		"__kcfi_typeid_ksu_uid_policy_get_snapshot",
		"__kcfi_typeid_manager_or_root",
		"__kcfi_typeid_noop_llseek",
		"__kcfi_typeid_only_manager",
		"__kcfi_typeid_only_root",
		"__kcfi_typeid_require_load_policy_perm",
		"__kcfi_typeid_setup_ksu_cred",
		"__ksu_is_allow_uid",
		"__ksu_is_allow_uid_for_current",
		"__param_allow_shell",
		"__param_block_modules",
		"__param_force_feature",
		"__param_norc",
		"__param_preinit",
		"__param_str_allow_shell",
		"__param_str_block_modules",
		"__param_str_force_feature",
		"__param_str_norc",
		"__param_str_preinit",
		"add_rule",
		"add_rule_raw",
		"add_try_umount",
		"add_type",
		"add_type_rule",
		"add_typeattribute",
		"add_xperm_rule",
		"add_xperm_rule_raw",
		"allow_list",
		"allow_list_count",
		"allow_shell",
		"allowed_for_su",
		"allowlist_mutex",
		"always_allow",
		"anon_inode_mnt",
		"anon_ksu_fops",
		"anon_ksu_ioctl",
		"anon_ksu_release",
		"apply_kernelsu_rules",
		"backup_sepolicy",
		"block_modules",
		"block_modules_param_ops",
		"block_modules_param_set",
		"cache_sid",
		"cached_adbd_sid",
		"cached_init_sid",
		"cached_manager_apk_path",
		"cached_su_sid",
		"cached_zygote_sid",
		"check_argv",
		"check_block",
		"copy_config_to_buf",
		"default_non_root_profile",
		"default_non_root_profile.0",
		"default_root_profile",
		"disable_seccomp",
		"do_check_fastbootd",
		"do_check_safemode",
		"do_disable_escape_to_root",
		"do_get_allow_list",
		"do_get_allow_list_common",
		"do_get_app_profile",
		"do_get_deny_list",
		"do_get_feature",
		"do_get_info",
		"do_get_info_legacy",
		"do_get_manager_appid",
		"do_get_sulog_fd",
		"do_get_wrapper_fd",
		"do_grant_root",
		"do_lookup_symbols",
		"do_manage_mark",
		"do_new_get_allow_list",
		"do_new_get_allow_list_common",
		"do_new_get_deny_list",
		"do_nuke_ext4_sysfs",
		"do_persistent_allow_list",
		"do_report_event",
		"do_report_event.boot_complete_lock",
		"do_report_event.post_fs_data_lock",
		"do_report_event.services_started",
		"do_set_app_profile",
		"do_set_feature",
		"do_set_init_pgrp",
		"do_set_sepolicy",
		"do_uid_granted_root",
		"do_uid_should_umount",
		"escape_to_root_for_adb_root",
		"escape_to_root_for_init",
		"escape_with_root_profile",
		"fake_cmdline_or_bootconfig",
		"fake_status",
		"fake_status_initialize_key",
		"feature_handlers",
		"feature_mutex",
		"feature_names",
		"filenametr_cmp",
		"filenametr_hash",
		"find_kernel_symbol_exact",
		"find_kernel_symbol_exact_cb",
		"fops_proxy",
		"force_feature_param_ops",
		"force_feature_param_set",
		"forced_mask",
		"forced_pending",
		"forced_values",
		"fsnotify_ops",
		"g_watch",
		"get_avtab_node",
		"get_pkg_from_apk_dir_path",
		"get_user_arg_ptr",
		"getenforce",
		"handle_sepolicy",
		"initialize_fake_status",
		"is_adbd",
		"is_first_zygote",
		"is_init",
		"is_init_second_stage_not_executed",
		"is_ksu_domain",
		"is_libadbroot_ok",
		"is_libadbroot_ok.kLibAdbRoot",
		"is_manager_apk",
		"is_selinux_setup",
		"is_selinux_setup.expected",
		"is_task_ksu_domain",
		"is_uid_exist",
		"is_zygote",
		"kallsyms_on_each_match_symbol_fn",
		"kernel_adb_root_feature_get",
		"kernel_adb_root_feature_set",
		"KERNEL_SU_RC",
		"kernel_umount_feature_get",
		"kernel_umount_feature_set",
		"kernel_umount_handler",
		"kernelsu_exit",
		"kernelsu_init",
		"ksu_adb_root",
		"ksu_adb_root_exit",
		"ksu_adb_root_handle_execveat",
		"ksu_adb_root_handler",
		"ksu_adb_root_init",
		"ksu_advance_original_types",
		"ksu_allow",
		"ksu_allowlist_exit",
		"ksu_allowlist_init",
		"ksu_allowxperm",
		"ksu_attribute",
		"ksu_auditallow",
		"ksu_auditallowxperm",
		"ksu_batch_cb",
		"ksu_batch_entry_cmp",
		"ksu_batch_key_cmp",
		"ksu_boot_completed",
		"ksu_create_file_wrapper",
		"ksu_cred",
		"ksu_defer_track_throne",
		"ksu_deny",
		"ksu_destroy_sepolicy",
		"ksu_dontaudit",
		"ksu_dontauditxperm",
		"ksu_dup_sepolicy",
		"ksu_enforce",
		"ksu_event_queue_close",
		"ksu_event_queue_destroy",
		"ksu_event_queue_drop",
		"ksu_event_queue_has_data",
		"ksu_event_queue_init",
		"ksu_event_queue_init.__key",
		"ksu_event_queue_init.__key.1",
		"ksu_event_queue_poll",
		"ksu_event_queue_push",
		"ksu_event_queue_read",
		"ksu_exists",
		"ksu_feature_apply_forced",
		"ksu_feature_exit",
		"ksu_feature_init",
		"ksu_feature_is_forced",
		"ksu_file_sid",
		"ksu_file_wrapper_d_ops",
		"ksu_file_wrapper_init",
		"ksu_file_wrapper_inode_fops",
		"ksu_first_match_cb",
		"ksu_free_mark",
		"ksu_fsnotify_group",
		"ksu_genfscon",
		"ksu_get_allow_list",
		"ksu_get_app_profile",
		"ksu_get_feature",
		"ksu_get_root_profile",
		"ksu_get_uid_policy_snapshot",
		"ksu_get_user_arg_ptr",
		"ksu_handle_execveat",
		"ksu_handle_execveat_init",
		"ksu_handle_execveat_ksud",
		"ksu_handle_execveat_ksud.app_process",
		"ksu_handle_execveat_ksud.system_bin_init",
		"ksu_handle_execveat_sucompat",
		"ksu_handle_faccessat",
		"ksu_handle_inode_event",
		"ksu_handle_input_handle_event",
		"ksu_handle_post_execveat_sucompat",
		"ksu_handle_setresuid",
		"ksu_handle_stat",
		"ksu_handle_sys_read",
		"ksu_handle_sys_reboot",
		"ksu_handle_umount",
		"ksu_handle_vfs_fstat",
		"ksu_init_symbol_resolver",
		"ksu_install_fd",
		"ksu_install_fd_tw_func",
		"ksu_install_fd_with_permissions",
		"ksu_install_file_wrapper",
		"ksu_install_rc_hook",
		"ksu_install_rc_hook.rc_hooked",
		"ksu_install_su_fd",
		"ksu_install_sulog_fd",
		"ksu_invalidate_manager_uid",
		"ksu_ioctl_handlers",
		"ksu_is_fastbootd_requested",
		"ksu_is_init_rc_hook_enabled",
		"ksu_is_input_hook_enabled",
		"ksu_is_safe_mode",
		"ksu_is_safe_mode.safe_mode",
		"ksu_is_su_session_fd",
		"ksu_is_uid_granted_root",
		"ksu_kernel_umount_enabled",
		"ksu_kernel_umount_exit",
		"ksu_kernel_umount_init",
		"ksu_ksud_exit",
		"ksu_ksud_init",
		"ksu_load_allow_list",
		"ksu_lookup_kernel_symbols",
		"ksu_manager_appid",
		"ksu_module_blacklist_exit",
		"ksu_module_blacklist_init",
		"ksu_module_mounted",
		"ksu_no_custom_rc",
		"ksu_observer_exit",
		"ksu_observer_init",
		"ksu_ops",
		"ksu_original_types_generation",
		"ksu_original_types_limit",
		"ksu_original_types_policy",
		"ksu_permissive",
		"ksu_persistent_allow_list",
		"ksu_preinit_enabled",
		"ksu_preinit_enabled_param",
		"ksu_preinit_exit",
		"ksu_preinit_file",
		"ksu_preinit_handle_execve",
		"ksu_preinit_handle_post_execveat",
		"ksu_preinit_init",
		"ksu_preinit_release",
		"ksu_preinit_runner_end",
		"ksu_preinit_runner_start",
		"ksu_prune_allowlist",
		"ksu_put_app_profile",
		"ksu_put_root_profile",
		"ksu_rc_len",
		"ksu_rc_pos",
		"ksu_register_feature_handler",
		"ksu_resolve_symbol_for_functable_hook",
		"ksu_seccomp_allow_cache",
		"ksu_seccomp_clear_cache",
		"ksu_selinux_hide_drop_backup_if_unused",
		"ksu_selinux_hide_enabled",
		"ksu_selinux_hide_exit",
		"ksu_selinux_hide_handle_post_fs_data",
		"ksu_selinux_hide_handle_second_stage",
		"ksu_selinux_hide_init",
		"ksu_selinux_hide_running",
		"ksu_selinux_inode",
		"ksu_selinux_superblock",
		"ksu_set_app_profile",
		"ksu_set_feature",
		"ksu_set_manager_appid",
		"ksu_set_original_types",
		"ksu_setuid_hook_exit",
		"ksu_setuid_hook_init",
		"ksu_setup_preinit_file",
		"ksu_sha256",
		"ksu_shell_su_adb_only",
		"ksu_shell_su_adb_only_exit",
		"ksu_shell_su_adb_only_init",
		"ksu_shell_su_allowed_for_current",
		"ksu_su_compat_enabled",
		"ksu_sucompat_exit",
		"ksu_sucompat_init",
		"ksu_sulog_capture",
		"ksu_sulog_capture_sucompat",
		"ksu_sulog_emit_grant_root",
		"ksu_sulog_emit_pending",
		"ksu_sulog_enabled",
		"ksu_sulog_events_exit",
		"ksu_sulog_events_init",
		"ksu_sulog_exit",
		"ksu_sulog_fd_active",
		"ksu_sulog_fd_exit",
		"ksu_sulog_fd_init",
		"ksu_sulog_fd_lock",
		"ksu_sulog_fops",
		"ksu_sulog_get_queue",
		"ksu_sulog_init",
		"ksu_sulog_is_enabled",
		"ksu_sulog_poll",
		"ksu_sulog_read",
		"ksu_sulog_release",
		"ksu_supercall_cleanup_state",
		"ksu_supercall_dump_commands",
		"ksu_supercall_handle_ioctl",
		"ksu_supercall_handle_ioctl._rs",
		"ksu_supercall_handle_ioctl._rs.1",
		"ksu_supercall_reboot_handler",
		"ksu_supercalls_exit",
		"ksu_supercalls_init",
		"ksu_throne_tracker_exit",
		"ksu_throne_tracker_init",
		"ksu_track_throne_tw_func",
		"ksu_type",
		"ksu_type_change",
		"ksu_type_is_original",
		"ksu_type_member",
		"ksu_type_transition",
		"ksu_typeattribute",
		"ksu_uid_policy_changed",
		"ksu_uid_policy_generation",
		"ksu_uid_policy_get_event_fd",
		"ksu_uid_policy_get_event_fd.__key",
		"ksu_uid_policy_get_snapshot",
		"ksu_uid_policy_mutex",
		"ksu_uid_policy_notify",
		"ksu_uid_should_umount",
		"ksu_unregister_feature_handler",
		"ksu_watch_dir_data_system",
		"ksu_wrapper_compat_ioctl",
		"ksu_wrapper_copy_file_range",
		"ksu_wrapper_d_dname",
		"ksu_wrapper_d_release",
		"ksu_wrapper_fadvise",
		"ksu_wrapper_fallocate",
		"ksu_wrapper_fasync",
		"ksu_wrapper_flock",
		"ksu_wrapper_flush",
		"ksu_wrapper_fsync",
		"ksu_wrapper_get_unmapped_area",
		"ksu_wrapper_iopoll",
		"ksu_wrapper_iterate",
		"ksu_wrapper_iterate_shared",
		"ksu_wrapper_llseek",
		"ksu_wrapper_lock",
		"ksu_wrapper_mmap",
		"ksu_wrapper_open",
		"ksu_wrapper_poll",
		"ksu_wrapper_read",
		"ksu_wrapper_read_iter",
		"ksu_wrapper_release",
		"ksu_wrapper_remap_file_range",
		"ksu_wrapper_sendpage",
		"ksu_wrapper_setlease",
		"ksu_wrapper_show_fdinfo",
		"ksu_wrapper_splice_read",
		"ksu_wrapper_splice_write",
		"ksu_wrapper_unlocked_ioctl",
		"ksu_wrapper_write",
		"ksu_wrapper_write_iter",
		"ksud_path",
		"LH_SUS_PATH_LOOP",
		"load_module_rc_once",
		"load_module_rc_once.loaded",
		"lookup_symbol_variant_cb",
		"manager_or_root",
		"module_rc_buf",
		"module_rc_len",
		"module_rc_pos",
		"mount_list",
		"mount_list_lock",
		"my_actor",
		"my_uname",
		"nuke_ext4_sysfs",
		"on_boot_completed",
		"on_module_mounted",
		"on_post_fs_data",
		"on_post_fs_data.done",
		"only_manager",
		"only_root",
		"OPEN_REDIRECT_HLIST",
		"orig_read",
		"orig_read_iter",
		"policy_generation",
		"policy_wait",
		"priority_uid_filter_bitmap",
		"put_perm_data",
		"read_iter_proxy",
		"read_proxy",
		"require_load_policy_perm",
		"reset_avc_cache",
		"root_groups",
		"sdcard_cleanup_dwork",
		"sdcard_cleanup_scheduled",
		"search_manager",
		"selinux_hide_feature_get",
		"selinux_hide_feature_set",
		"selinux_hide_handler",
		"selinux_hide_mutex",
		"set_type_state",
		"setenforce",
		"setup_groups",
		"setup_ksu_cred",
		"setup_ld_preload",
		"setup_ld_preload.kLdLibraryPath",
		"setup_ld_preload.kLdPreload",
		"setup_mount_ns",
		"setup_selinux",
		"sh_path",
		"shell_su_adb_only_feature_get",
		"shell_su_adb_only_feature_set",
		"shell_su_adb_only_handler",
		"su_compat_feature_get",
		"su_compat_feature_set",
		"su_compat_handler",
		"su_path",
		"sulog_feature_get",
		"sulog_feature_set",
		"sulog_handler",
		"sulog_queue",
		"SUS_AVD_ALLOWED_HLIST",
		"SUS_KSTAT_HLIST",
		"sus_path_uid_filter_bitmap",
		"SUS_TYPE_HLIST",
		"susfs_add_open_redirect",
		"susfs_add_sus_avd_allowed_by_type",
		"susfs_add_sus_avd_allowed_by_type._rs",
		"susfs_add_sus_kstat",
		"susfs_add_sus_map",
		"susfs_add_sus_path",
		"susfs_add_sus_path_loop",
		"susfs_add_sus_type",
		"susfs_add_sus_type._rs",
		"susfs_alloc_non_unshare_ksu_vfsmnt",
		"susfs_bootconfig_fake_list",
		"susfs_disable_sdcard_not_decrypted",
		"susfs_enable_log",
		"susfs_extra_works",
		"susfs_fake_bootconfig_value",
		"susfs_fake_cmdline_or_bootconfig_seqlock",
		"susfs_fake_qstr_name",
		"susfs_fsnotify_group",
		"susfs_get_current_sid",
		"susfs_get_enabled_features",
		"susfs_get_non_sus_mnt_id_from_mnt",
		"susfs_get_non_sus_vfsmnt_from_vfsmnt",
		"susfs_get_sid_from_name",
		"susfs_handle_sdcard_inode_event",
		"susfs_init",
		"susfs_init_sid",
		"susfs_is_avc_log_spoofing_enabled",
		"susfs_is_current_init_domain",
		"susfs_is_current_ksu_domain",
		"susfs_is_current_zygote_domain",
		"susfs_is_current_zygote_next_domain",
		"susfs_is_fake_cmdline_or_bootconfig_buffer_set",
		"susfs_is_hide_sus_mnts_for_non_su_procs_enabled",
		"susfs_is_inode_sus_kstat",
		"susfs_is_inode_sus_path",
		"susfs_is_log_enabled",
		"susfs_is_priority_uid_filtered",
		"susfs_is_sdcard_android_data_not_decrypted",
		"susfs_is_sid_equal",
		"susfs_is_sign_of_zn",
		"susfs_is_sus_type_rcu",
		"susfs_is_uid_allowed_for_sus_path",
		"susfs_is_uname_spoof_buffer_set",
		"susfs_is_vma_addr_sus",
		"susfs_ksu_sid",
		"susfs_mark_inode_sus_kstat",
		"susfs_mark_sus_vma_addr_end_for_zn",
		"susfs_mutex_lock_open_redirect",
		"susfs_mutex_lock_priority_uid_filter",
		"susfs_mutex_lock_sus_avd_allowed_hlist",
		"susfs_mutex_lock_sus_kstat",
		"susfs_mutex_lock_sus_path",
		"susfs_mutex_lock_sus_path_uid_filter",
		"susfs_mutex_lock_sus_type",
		"susfs_open_redirect_spoof_do_proc_readlink",
		"susfs_open_redirect_spoof_do_sys_openat",
		"susfs_open_redirect_spoof_show_map_vma_srcu",
		"susfs_open_redirect_spoof_vfs_readlink",
		"susfs_parse_priority_app_names",
		"susfs_parse_priority_app_strings",
		"susfs_parse_sus_path_app_names",
		"susfs_parse_sus_path_app_strings",
		"susfs_priority_app_strings",
		"susfs_priority_app_strings_running",
		"susfs_priority_app_strings_worker",
		"susfs_priv_app_sid",
		"susfs_run_extra_works",
		"susfs_sdcard_cleanup_fn",
		"susfs_sdcard_monitor_fn",
		"susfs_security_compute_av_user",
		"susfs_security_context_str_to_sid",
		"susfs_security_context_to_sid",
		"susfs_security_context_to_sid_core",
		"susfs_security_context_to_sid_default",
		"susfs_security_context_to_sid_force",
		"susfs_set_avc_log_spoofing",
		"susfs_set_batch_sid",
		"susfs_set_cmdline_or_bootconfig",
		"susfs_set_hide_sus_mnts_for_non_su_procs",
		"susfs_set_priority_uid_filter",
		"susfs_set_priority_uid_filter.is_uid_filter_set_before",
		"susfs_set_sus_path_uid_filter",
		"susfs_set_sus_path_uid_filter.is_uid_filter_set_before",
		"susfs_set_uname",
		"susfs_show_mountinfo",
		"susfs_show_variant",
		"susfs_show_version",
		"susfs_show_vfsmnt",
		"susfs_show_vfsstat",
		"susfs_spoof_avd_allowed_rcu",
		"susfs_spoof_cmdline_or_bootconfig",
		"susfs_spoof_uname",
		"susfs_srcu_open_redirect",
		"susfs_srcu_open_redirect_srcu_data",
		"susfs_srcu_sus_path_loop",
		"susfs_srcu_sus_path_loop_srcu_data",
		"susfs_start_sdcard_monitor_fn",
		"susfs_sus_kstat_spoof_generic_fillattr",
		"susfs_sus_kstat_spoof_inotify_fdinfo",
		"susfs_sus_kstat_spoof_proc_fd_seq_show",
		"susfs_sus_kstat_spoof_show_map_vma",
		"susfs_sus_kstat_spoof_vfs_statfs",
		"susfs_sus_path_app_strings",
		"susfs_sus_path_app_strings_running",
		"susfs_sus_path_app_strings_worker",
		"susfs_sus_vma_addr_end",
		"susfs_sus_vma_addr_start",
		"susfs_switch_to_ksu_domain",
		"susfs_uname_seqlock",
		"susfs_update_sus_kstat",
		"susfs_watch_dir_data_media_0",
		"susfs_zygote_next_sid",
		"susfs_zygote_sid",
		"throne_tracker_mutex",
		"track_throne",
		"uid_policy_fops",
		"uid_policy_poll",
		"uid_policy_read",
		"uid_policy_release",
		"volumedown_pressed_count",
		"volumeup_pressed_count",
		NULL
	};

	/* Symbols which vary between passes.  Passes 1 and 2 must have
	 * identical symbol lists.  The kallsyms_* symbols below are only added
	 * after pass 1, they would be included in pass 2 when --all-symbols is
	 * specified so exclude them to get a stable symbol list.
	 */
	static char *special_symbols[] = {
		"kallsyms_addresses",
		"kallsyms_num_syms",
		"kallsyms_names",
		"kallsyms_markers",
		"kallsyms_token_table",
		"kallsyms_token_index",

	/* Exclude linker generated symbols which vary between passes */
		"_SDA_BASE_",		/* ppc */
		"_SDA2_BASE_",		/* ppc */
		NULL };

	static char *special_suffixes[] = {
		"_veneer",		/* arm */
		NULL };

	int i;
	char *sym_name = (char *)s->sym + 1;


	if (s->addr < kernel_start_addr)
		return 0;

	/* skip prefix char */
	if (symbol_prefix_char && *sym_name == symbol_prefix_char)
		sym_name++;


	/* if --all-symbols is not specified, then symbols outside the text
	 * and inittext sections are discarded */
	if (!all_symbols) {
		if (symbol_in_range(s, text_ranges,
				    ARRAY_SIZE(text_ranges)) == 0)
			return 0;
		/* Corner case.  Discard any symbols with the same value as
		 * _etext _einittext; they can move between pass 1 and 2 when
		 * the kallsyms data are added.  If these symbols move then
		 * they may get dropped in pass 2, which breaks the kallsyms
		 * rules.
		 */
		if ((s->addr == text_range_text->end &&
				strcmp(sym_name,
				       text_range_text->end_sym)) ||
		    (s->addr == text_range_inittext->end &&
				strcmp(sym_name,
				       text_range_inittext->end_sym)))
			return 0;
	}

	if (ksu_susfs_symbol_hide) {
		const char * const *p;

		for (p = ksu_susfs_prefixes; *p; p++)
			if (!strcmp(sym_name, *p))
				return 0;
	}

	/* Exclude symbols which vary between passes. */
	for (i = 0; special_symbols[i]; i++)
		if (strcmp(sym_name, special_symbols[i]) == 0)
			return 0;

	for (i = 0; special_suffixes[i]; i++) {
		int l = strlen(sym_name) - strlen(special_suffixes[i]);

		if (l >= 0 && strcmp(sym_name + l, special_suffixes[i]) == 0)
			return 0;
	}

	return 1;
}

static void read_map(FILE *in)
{
	while (!feof(in)) {
		if (table_cnt >= table_size) {
			table_size += 10000;
			table = realloc(table, sizeof(*table) * table_size);
			if (!table) {
				fprintf(stderr, "out of memory\n");
				exit (1);
			}
		}
		if (read_symbol(in, &table[table_cnt]) == 0) {
			table[table_cnt].start_pos = table_cnt;
			table_cnt++;
		}
	}
}

static void output_label(char *label)
{
	if (symbol_prefix_char)
		printf(".globl %c%s\n", symbol_prefix_char, label);
	else
		printf(".globl %s\n", label);
	printf("\tALGN\n");
	if (symbol_prefix_char)
		printf("%c%s:\n", symbol_prefix_char, label);
	else
		printf("%s:\n", label);
}

/* uncompress a compressed symbol. When this function is called, the best table
 * might still be compressed itself, so the function needs to be recursive */
static int expand_symbol(unsigned char *data, int len, char *result)
{
	int c, rlen, total=0;

	while (len) {
		c = *data;
		/* if the table holds a single char that is the same as the one
		 * we are looking for, then end the search */
		if (best_table[c][0]==c && best_table_len[c]==1) {
			*result++ = c;
			total++;
		} else {
			/* if not, recurse and expand */
			rlen = expand_symbol(best_table[c], best_table_len[c], result);
			total += rlen;
			result += rlen;
		}
		data++;
		len--;
	}
	*result=0;

	return total;
}

static int symbol_absolute(struct sym_entry *s)
{
	return toupper(s->sym[0]) == 'A';
}

static void write_src(void)
{
	unsigned int i, k, off;
	unsigned int best_idx[256];
	unsigned int *markers;
	char buf[KSYM_NAME_LEN];

	printf("#include <asm/types.h>\n");
	printf("#if BITS_PER_LONG == 64\n");
	printf("#define PTR .quad\n");
	printf("#define ALGN .align 8\n");
	printf("#else\n");
	printf("#define PTR .long\n");
	printf("#define ALGN .align 4\n");
	printf("#endif\n");

	printf("\t.section .rodata, \"a\"\n");

	/* Provide proper symbols relocatability by their '_text'
	 * relativeness.  The symbol names cannot be used to construct
	 * normal symbol references as the list of symbols contains
	 * symbols that are declared static and are private to their
	 * .o files.  This prevents .tmp_kallsyms.o or any other
	 * object from referencing them.
	 */
	output_label("kallsyms_addresses");
	for (i = 0; i < table_cnt; i++) {
		if (!symbol_absolute(&table[i])) {
			if (_text <= table[i].addr)
				printf("\tPTR\t_text + %#llx\n",
					table[i].addr - _text);
			else
				printf("\tPTR\t_text - %#llx\n",
					_text - table[i].addr);
		} else {
			printf("\tPTR\t%#llx\n", table[i].addr);
		}
	}
	printf("\n");

	output_label("kallsyms_num_syms");
	printf("\tPTR\t%d\n", table_cnt);
	printf("\n");

	/* table of offset markers, that give the offset in the compressed stream
	 * every 256 symbols */
	markers = malloc(sizeof(unsigned int) * ((table_cnt + 255) / 256));
	if (!markers) {
		fprintf(stderr, "kallsyms failure: "
			"unable to allocate required memory\n");
		exit(EXIT_FAILURE);
	}

	output_label("kallsyms_names");
	off = 0;
	for (i = 0; i < table_cnt; i++) {
		if ((i & 0xFF) == 0)
			markers[i >> 8] = off;

		printf("\t.byte 0x%02x", table[i].len);
		for (k = 0; k < table[i].len; k++)
			printf(", 0x%02x", table[i].sym[k]);
		printf("\n");

		off += table[i].len + 1;
	}
	printf("\n");

	output_label("kallsyms_markers");
	for (i = 0; i < ((table_cnt + 255) >> 8); i++)
		printf("\tPTR\t%d\n", markers[i]);
	printf("\n");

	free(markers);

	output_label("kallsyms_token_table");
	off = 0;
	for (i = 0; i < 256; i++) {
		best_idx[i] = off;
		expand_symbol(best_table[i], best_table_len[i], buf);
		printf("\t.asciz\t\"%s\"\n", buf);
		off += strlen(buf) + 1;
	}
	printf("\n");

	output_label("kallsyms_token_index");
	for (i = 0; i < 256; i++)
		printf("\t.short\t%d\n", best_idx[i]);
	printf("\n");
}


/* table lookup compression functions */

/* count all the possible tokens in a symbol */
static void learn_symbol(unsigned char *symbol, int len)
{
	int i;

	for (i = 0; i < len - 1; i++)
		token_profit[ symbol[i] + (symbol[i + 1] << 8) ]++;
}

/* decrease the count for all the possible tokens in a symbol */
static void forget_symbol(unsigned char *symbol, int len)
{
	int i;

	for (i = 0; i < len - 1; i++)
		token_profit[ symbol[i] + (symbol[i + 1] << 8) ]--;
}

/* remove all the invalid symbols from the table and do the initial token count */
static void build_initial_tok_table(void)
{
	unsigned int i, pos;

	pos = 0;
	for (i = 0; i < table_cnt; i++) {
		if ( symbol_valid(&table[i]) ) {
			if (pos != i)
				table[pos] = table[i];
			learn_symbol(table[pos].sym, table[pos].len);
			pos++;
		} else {
			free(table[i].sym);
		}
	}
	table_cnt = pos;
}

static void *find_token(unsigned char *str, int len, unsigned char *token)
{
	int i;

	for (i = 0; i < len - 1; i++) {
		if (str[i] == token[0] && str[i+1] == token[1])
			return &str[i];
	}
	return NULL;
}

/* replace a given token in all the valid symbols. Use the sampled symbols
 * to update the counts */
static void compress_symbols(unsigned char *str, int idx)
{
	unsigned int i, len, size;
	unsigned char *p1, *p2;

	for (i = 0; i < table_cnt; i++) {

		len = table[i].len;
		p1 = table[i].sym;

		/* find the token on the symbol */
		p2 = find_token(p1, len, str);
		if (!p2) continue;

		/* decrease the counts for this symbol's tokens */
		forget_symbol(table[i].sym, len);

		size = len;

		do {
			*p2 = idx;
			p2++;
			size -= (p2 - p1);
			memmove(p2, p2 + 1, size);
			p1 = p2;
			len--;

			if (size < 2) break;

			/* find the token on the symbol */
			p2 = find_token(p1, size, str);

		} while (p2);

		table[i].len = len;

		/* increase the counts for this symbol's new tokens */
		learn_symbol(table[i].sym, len);
	}
}

/* search the token with the maximum profit */
static int find_best_token(void)
{
	int i, best, bestprofit;

	bestprofit=-10000;
	best = 0;

	for (i = 0; i < 0x10000; i++) {
		if (token_profit[i] > bestprofit) {
			best = i;
			bestprofit = token_profit[i];
		}
	}
	return best;
}

/* this is the core of the algorithm: calculate the "best" table */
static void optimize_result(void)
{
	int i, best;

	/* using the '\0' symbol last allows compress_symbols to use standard
	 * fast string functions */
	for (i = 255; i >= 0; i--) {

		/* if this table slot is empty (it is not used by an actual
		 * original char code */
		if (!best_table_len[i]) {

			/* find the token with the breates profit value */
			best = find_best_token();
			if (token_profit[best] == 0)
				break;

			/* place it in the "best" table */
			best_table_len[i] = 2;
			best_table[i][0] = best & 0xFF;
			best_table[i][1] = (best >> 8) & 0xFF;

			/* replace this token in all the valid symbols */
			compress_symbols(best_table[i], i);
		}
	}
}

/* start by placing the symbols that are actually used on the table */
static void insert_real_symbols_in_table(void)
{
	unsigned int i, j, c;

	memset(best_table, 0, sizeof(best_table));
	memset(best_table_len, 0, sizeof(best_table_len));

	for (i = 0; i < table_cnt; i++) {
		for (j = 0; j < table[i].len; j++) {
			c = table[i].sym[j];
			best_table[c][0]=c;
			best_table_len[c]=1;
		}
	}
}

static void optimize_token_table(void)
{
	build_initial_tok_table();

	insert_real_symbols_in_table();

	/* When valid symbol is not registered, exit to error */
	if (!table_cnt) {
		fprintf(stderr, "No valid symbol.\n");
		exit(1);
	}

	optimize_result();
}

/* guess for "linker script provide" symbol */
static int may_be_linker_script_provide_symbol(const struct sym_entry *se)
{
	const char *symbol = (char *)se->sym + 1;
	int len = se->len - 1;

	if (len < 8)
		return 0;

	if (symbol[0] != '_' || symbol[1] != '_')
		return 0;

	/* __start_XXXXX */
	if (!memcmp(symbol + 2, "start_", 6))
		return 1;

	/* __stop_XXXXX */
	if (!memcmp(symbol + 2, "stop_", 5))
		return 1;

	/* __end_XXXXX */
	if (!memcmp(symbol + 2, "end_", 4))
		return 1;

	/* __XXXXX_start */
	if (!memcmp(symbol + len - 6, "_start", 6))
		return 1;

	/* __XXXXX_end */
	if (!memcmp(symbol + len - 4, "_end", 4))
		return 1;

	return 0;
}

static int prefix_underscores_count(const char *str)
{
	const char *tail = str;

	while (*tail == '_')
		tail++;

	return tail - str;
}

static int compare_symbols(const void *a, const void *b)
{
	const struct sym_entry *sa;
	const struct sym_entry *sb;
	int wa, wb;

	sa = a;
	sb = b;

	/* sort by address first */
	if (sa->addr > sb->addr)
		return 1;
	if (sa->addr < sb->addr)
		return -1;

	/* sort by "weakness" type */
	wa = (sa->sym[0] == 'w') || (sa->sym[0] == 'W');
	wb = (sb->sym[0] == 'w') || (sb->sym[0] == 'W');
	if (wa != wb)
		return wa - wb;

	/* sort by "linker script provide" type */
	wa = may_be_linker_script_provide_symbol(sa);
	wb = may_be_linker_script_provide_symbol(sb);
	if (wa != wb)
		return wa - wb;

	/* sort by the number of prefix underscores */
	wa = prefix_underscores_count((const char *)sa->sym + 1);
	wb = prefix_underscores_count((const char *)sb->sym + 1);
	if (wa != wb)
		return wa - wb;

	/* sort by initial order, so that other symbols are left undisturbed */
	return sa->start_pos - sb->start_pos;
}

static void sort_symbols(void)
{
	qsort(table, table_cnt, sizeof(struct sym_entry), compare_symbols);
}

static void make_percpus_absolute(void)
{
	unsigned int i;

	for (i = 0; i < table_cnt; i++)
		if (symbol_in_range(&table[i], &percpu_range, 1))
			table[i].sym[0] = 'A';
}

int main(int argc, char **argv)
{
	if (argc >= 2) {
		int i;
		for (i = 1; i < argc; i++) {
			if(strcmp(argv[i], "--all-symbols") == 0)
				all_symbols = 1;
			else if (strcmp(argv[i], "--ksu-susfs-symbol-hide") == 0)
				ksu_susfs_symbol_hide = 1;
			else if (strcmp(argv[i], "--absolute-percpu") == 0)
				absolute_percpu = 1;
			else if (strncmp(argv[i], "--symbol-prefix=", 16) == 0) {
				char *p = &argv[i][16];
				/* skip quote */
				if ((*p == '"' && *(p+2) == '"') || (*p == '\'' && *(p+2) == '\''))
					p++;
				symbol_prefix_char = *p;
			} else if (strncmp(argv[i], "--page-offset=", 14) == 0) {
				const char *p = &argv[i][14];
				kernel_start_addr = strtoull(p, NULL, 16);
			} else
				usage();
		}
	} else if (argc != 1)
		usage();

	read_map(stdin);
	if (absolute_percpu)
		make_percpus_absolute();
	sort_symbols();
	optimize_token_table();
	write_src();

	return 0;
}
