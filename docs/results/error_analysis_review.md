# Error analysis — 30 mẫu sai (seed 57)

Mỗi mẫu: đoạn hàm quanh `<S2SV_StartBug>`, bản vá đúng, top-1 của model (beam 50), đặc trưng tự động và nhãn.

## row 44 — CWE-200 CVE-2018-18839 — leaked

func 1964 BPE, bug tại token 1001 (**bị cắt**), 1 đoạn sửa, target 70 BPE, token mới: `fix_google_param`, CWE trong train: 286, giống ký tự: 0.044

**Nhãn:** `truncated` — lỗi ở token 1001/1964; top-1 lặp khối buffer_strcat

```c
… ig" ) ) { google_sig = tqx_value ; google_timestamp = strtoul ( google_sig , NULL , 0 ) ; } else if ( ! strcmp ( tqx_name , "out" ) ) { google_out = tqx_value ; format = web_client_api_request_v1_data_google_format ( google_out ) ; } else if ( ! strcmp ( tqx_name , "responseHandler" ) ) responseHandler = tqx_value ; else if ( ! strcmp ( tqx_name , "outFileName" ) ) outFileName = tqx_value ; } } } <S2SV_StartBug> if ( ! chart || ! * chart ) { <S2SV_EndBug> buffer_sprintf ( w -> response . data , "No<S2SV_blank>chart<S2SV_blank>id<S2SV_blank>is<S2SV_blank>given<S2SV_blank>at<S2SV_blank>the<S2SV_blank>request." ) ; goto cleanup ; } RRDSET * st = rrdset_find ( host , chart ) ; if ( ! st ) st = rrdset_find_byname ( host , chart ) ; if ( ! st ) { buffer_strcat ( w -> response . data , "Chart<S2SV_blank>is<S2SV_blank>not<S2SV_blank>found:<S2SV_blank>" )  …
```

Bản vá đúng:

```
<S2SV_ModStart> } } } fix_google_param ( google_out ) ; fix_google_param ( google_sig ) ; fix_google_param ( google_reqId ) ; fix_google_param ( google_version ) ; fix_google_param ( responseHandler ) ; fix_google_param ( outFileName ) ;
```

Top-1:

```
<S2SV_ModStart> ) continue ; char * google_param = NULL ; if (! google_param ) google_param = mystrsep ( & value, "=" ) ; if (! google_param ) google_param = mystrsep ( & value, "=" ) ; if (! google_param ) google_param = buffer_create ( 100 ) ; buffer_strcat ( google_param, "|" ) ; buffer_strcat ( google_param, value ) ; if (! google_param ) google_param = buffer_create ( 100 ) ; buffer_strcat ( google_param, "|" ) ; buffer_strcat ( google_param, value ) ; if (! google_param ) google_param = buffer_create ( 100 ) ; buffer_strcat ( google_param, "|" ) ; buffer_strcat ( google_param, value ) ; } else if (! google_param ) google_param = buffer_create ( 100 ) ; buffer_strcat ( google_param, value ) ; if (! google_param ) google_param = buffer_create ( 100 ) ; buffer_strcat ( google_param, "|" ) ; buffer_strcat ( google_param, value ) ;
```

## row 101 — CWE-264 CVE-2015-1342 — leaked

func 735 BPE, bug tại token 370, 1 đoạn sửa, target 35 BPE, token mới: `caller_may_see_dir`, CWE trong train: 294, giống ký tự: 0.231

**Nhãn:** `new_tokens` — bản vá gọi hàm mới caller_may_see_dir; top-1 xáo lại điều kiện cũ

```c
… ick_controller_from_path ( fc , path ) ; if ( ! controller ) return - EIO ; cgroup = find_cgroup_in_path ( path ) ; if ( ! cgroup ) { sb -> st_mode = S_IFDIR | 00755 ; sb -> st_nlink = 2 ; return 0 ; } get_cgdir_and_path ( cgroup , & cgdir , & fpath ) ; if ( ! fpath ) { path1 = "/" ; path2 = cgdir ; } else { path1 = cgdir ; path2 = fpath ; } if ( is_child_cgroup ( controller , path1 , path2 ) ) { <S2SV_StartBug> if ( ! caller_is_in_ancestor ( fc -> pid , controller , cgroup , NULL ) ) { <S2SV_EndBug> sb -> st_mode = S_IFDIR | 00555 ; sb -> st_nlink = 2 ; ret = 0 ; goto out ; } if ( ! fc_may_access ( fc , controller , cgroup , NULL , O_RDONLY ) ) { ret = - EACCES ; goto out ; } sb -> st_mode = S_IFDIR | 00755 ; k = cgfs_get_key ( controller , cgroup , "tasks" ) ; if ( ! k ) { sb -> st_uid = sb -> st_gid = 0 ; } else { sb -> st_uid = k -> uid ; sb -> st_gid = k -> gid ; } free_key ( k ) ; sb -> …
```

Bản vá đúng:

```
<S2SV_ModStart> if ( ! caller_may_see_dir ( fc -> pid , controller , cgroup ) ) { ret = - ENOENT ; goto out ; } if ( !
```

Top-1:

```
<S2SV_ModStart> if (! caller_is_in_ancestor ( fc -> pid, controller, cgroup, NULL ) &&! fc_may_access ( fc, controller, cgroup, O_RDONLY ) ) { sb -> st_mode = S_IFDIR | 00555 ; sb -> st_nlink = 2 ; ret = 0 ; goto out ; } if (! fc_may_access ( fc, controller, cgroup, NULL, O_RDONLY ) ) { sb -> st_mode = S_IFDIR | 00555 ; sb -> st_nlink = 2 ; ret = 0 ; goto out ; } if (! caller_is_in_ancestor ( fc -> pid, controller, cgroup, NULL ) ) { sb -> st_mode = S_IFDIR | 00555 ; sb -> st_nlink = 2 ; ret = 0 ; goto out ; } if (! caller_is_in_ancestor ( fc -> pid, controller, cgroup, NULL ) ) { sb -> st_mode = S_IFDIR | 00555 ; sb -> st_nlink = 2 ; goto out ; } if (! caller_is_in_ancestor ( fc -> pid, controller,
```

## row 136 — CWE-189 CVE-2011-4131 — clean

func 395 BPE, bug tại token 29, 8 đoạn sửa, target 209 BPE, token mới: `"NFS:<S2SV_blank>acl<S2SV_blank>reply:<S2SV_blank>attrlen<S2SV_blank>%u<S2SV_blank>><S2SV_blank>recvd<S2SV_blank>%u\\n" 2 NFS4_ACL_LEN_REQUEST acl_data_offset acl_flags be32_to_cpup bm_p nfs_getaclres res`, CWE trong train: 171, giống ký tự: 0.303

**Nhãn:** `multi_hunk_partial` — 8 đoạn, đổi tham số sang struct nfs_getaclres mới

```c
CWE-189 static int decode_getacl ( struct xdr_stream * xdr , struct rpc_rqst * req , <S2SV_StartBug> size_t * acl_len ) <S2SV_EndBug> { <S2SV_StartBug> __be32 * savep ; <S2SV_EndBug> uint32_t attrlen , bitmap [ 3 ] = { 0 } ; struct kvec * iov = req -> rq_rcv_buf . head ; int status ; <S2SV_StartBug> * acl_len = 0 ; <S2SV_EndBug> if ( ( status = decode_op_hdr ( xdr , OP_GETATTR ) ) != 0 ) <S2SV_StartBug> goto out ; <S2SV_EndBug> if ( ( status = decode_attr_bitmap ( xdr , bitmap ) ) != 0 ) goto out ; if ( ( status = decode_attr_l …
```

Bản vá đúng:

```
<S2SV_ModStart> * req , struct nfs_getaclres * res <S2SV_ModEnd> ) { __be32 <S2SV_ModStart> __be32 * savep , * bm_p <S2SV_ModStart> int status ; res -> <S2SV_ModEnd> acl_len = 0 <S2SV_ModStart> ) goto out ; bm_p = xdr -> p <S2SV_ModStart> u32 recvd ; xdr -> p = bm_p ; res -> acl_data_offset = be32_to_cpup ( bm_p ) + 2 ; res -> acl_data_offset <<= 2 ; <S2SV_ModStart> iov -> iov_base ; attrlen += res -> acl_data_offset <S2SV_ModStart> recvd ) { if ( res -> acl_flags & NFS4_ACL_LEN_REQUEST ) { res -> acl_len = attrlen ; goto out ; } dprintk ( "NFS:<S2SV_blank>acl<S2SV_blank>reply:<S2SV_blank>attrlen<S2SV_blank>%u<S2SV_blank>><S2SV_blank>recvd<S2SV_blank>%u\\n" <S2SV_ModEnd> , attrlen , <S2SV_ModStart> attrlen ) ; res -> <S2SV_ModEnd> acl_len = attrlen
```

Top-1:

```
<S2SV_ModStart> req, size_t <S2SV_ModEnd> acl_len ) { <S2SV_ModStart> int status ; __be32 * savep ; uint32_t attrlen <S2SV_ModEnd> ; bitmap [ <S2SV_ModStart>, bitmap ) ; if ( ( status = decode_op_hdr ( xdr, OP_GETATTR ) )!= 0 ) goto out ; if ( ( status = decode_attr_bitmap ( xdr, bitmap ) )!= 0 ) goto out ; if ( ( status = decode_attr_length ( xdr, & attrlen, & savep ) )!= 0 ) goto out ; <S2SV_ModEnd> if ( ( <S2SV_ModStart> ( "NFS: <S2SV_blank> server <S2SV_blank> cheating <S2SV_blank> in <S2SV_blank> getattr" <S2SV_ModEnd> " <S2SV_blank> acl <S2SV_blank> reply: <S2SV_blank> attrlen <S2SV_blank> %u <S2SV_blank> > <S2SV_blank> recvd <S2SV_blank> %u\\n", attrlen <S2SV_ModStart> ( "NFS: <S2SV_blank> server <S2SV_blank> cheating <S2SV_blank> in <S2SV_blank> getattr" <S2SV_ModEnd> " <S2SV_blank> acl <S2SV_blank> reply: <S2SV_blank> attrlen <S2SV_blank> %u <S2SV_blank> > <S2SV_blank> recvd <S2SV_blank> %u\\n", attrlen, recvd ) ; <S2SV_ModEnd> * acl_len = <S2SV_ModStart> acl_len = attrlen <S2SV_ModEnd> ; } else
```

## row 190 — CWE-189 CVE-2014-3587 — leaked

func 2207 BPE, bug tại token 788 (**bị cắt**), 1 đoạn sửa, target 9 BPE, token mới: `—`, CWE trong train: 171, giống ký tự: 0.299

**Nhãn:** `near_miss` — lỗi ở token 788 (bị cắt) nhưng top-1 thêm check q < p tương đương ngữ nghĩa — cặp leaked, dấu hiệu nhớ train

```c
… m_offset ( sst , h , e , 0 , __LINE__ ) == - 1 ) goto out ; for ( i = 0 ; i < sh . sh_properties ; i ++ ) { size_t ofs , tail = ( i << 1 ) + 1 ; if ( cdf_check_stream_offset ( sst , h , p , tail * sizeof ( uint32_t ) , __LINE__ ) == - 1 ) goto out ; ofs = CDF_GETUINT32 ( p , tail ) ; q = ( const uint8_t * ) ( const void * ) ( ( const char * ) ( const void * ) p + ofs - 2 * sizeof ( uint32_t ) ) ; <S2SV_StartBug> if ( q > e ) { <S2SV_EndBug> DPRINTF ( ( "Ran<S2SV_blank>of<S2SV_blank>the<S2SV_blank>end<S2SV_blank>%p<S2SV_blank>><S2SV_blank>%p\\n" , q , e ) ) ; goto out ; } inp [ i ] . pi_id = CDF_GETUINT32 ( p , i << 1 ) ; inp [ i ] . pi_type = CDF_GETUINT32 ( q , 0 ) ; DPRINTF ( ( "%" SIZE_T_FORMAT "u)<S2SV_blank>id=%x<S2SV_blank>type=%x<S2SV_blank>offs=0x%tx,0x%x\\n" , i , inp [ i ] . pi_id , inp [ i ] . pi_type , q - p , offs ) ) ; …
```

Bản vá đúng:

```
<S2SV_ModStart> if ( q < p || q
```

Top-1:

```
<S2SV_ModStart> if ( q < p ) { DPRINTF ( ( "Wrapped <S2SV_blank> around <S2SV_blank> %p <S2SV_blank> < <S2SV_blank> %p\\n", q, p ) ) ; goto out ; } if ( q
```

## row 195 — CWE-200 CVE-2015-5302 — leaked

func 196 BPE, bug tại token 162, 1 đoạn sửa, target 15 BPE, token mới: `—`, CWE trong train: 286, giống ký tự: 0.411

**Nhãn:** `wrong_strategy` — bản vá xoá lời gọi reload; top-1 bọc lời gọi trong if với tham số sai

```c
…  * new_value ) { if ( ! g_hash_table_lookup ( g_loaded_texts , name ) ) return ; const char * old_value = g_cd ? problem_data_get_content_or_NULL ( g_cd , name ) : "" ; if ( ! old_value ) old_value = "" ; if ( strcmp ( new_value , old_value ) != 0 ) { struct dump_dir * dd = wizard_open_directory_for_writing ( g_dump_dir_name ) ; if ( dd ) dd_save_text ( dd , name , new_value ) ; dd_close ( dd ) ; <S2SV_StartBug> problem_data_reload_from_dump_dir ( ) ; <S2SV_EndBug> update_gui_state_from_problem_data ( 0 ) ; } }

```

Bản vá đúng:

```
<S2SV_ModStart> dd ) ; <S2SV_ModEnd> } } <S2SV_null>
```

Top-1:

```
<S2SV_ModStart> dd ) ; if ( g_cd ) problem_data_reload_from_dump_dir ( g_cd ) ;
```

## row 231 — CWE-284 CVE-2014-9422 — leaked

func 674 BPE, bug tại token 467, 2 đoạn sửa, target 66 BPE, token mới: `data_eq_string`, CWE trong train: 118, giống ký tự: 0.555

**Nhãn:** `new_tokens` — cần data_eq_string; top-1 giữ strncmp

```c
… } kctx = handle -> context ; ret = gss_to_krb5_name_1 ( rqstp , kctx , name , & princ , & gss_str ) ; if ( ret == 0 ) goto fail_name ; slen = gss_str . length ; trunc_name ( & slen , & sdots ) ; if ( krb5_princ_size ( kctx , princ ) != 2 ) goto fail_princ ; c1 = krb5_princ_component ( kctx , princ , 0 ) ; c2 = krb5_princ_component ( kctx , princ , 1 ) ; realm = krb5_princ_realm ( kctx , princ ) ; <S2SV_StartBug> if ( strncmp ( handle -> params . realm , realm -> data , realm -> length ) == 0 <S2SV_EndBug> && strncmp ( "kadmin" , c1 -> data , c1 -> length ) == 0 ) { if ( strncmp ( "history" , c2 -> data , c2 -> length ) == 0 ) goto fail_princ ; else success = 1 ; } fail_princ : if ( ! success ) { krb5_klog_syslog ( LOG_ERR , _ ( "bad<S2SV_blank>service<S2SV_blank>principal<S2SV_blank>%.*s%s" ) , ( int ) slen , ( char * ) gss_str . value , sdots ) ; } gss_release_buffer ( & min_stat , & gss_str ) ;  …
```

Bản vá đúng:

```
<S2SV_ModStart> princ ) ; success = data_eq_string ( * realm , <S2SV_ModEnd> handle -> params <S2SV_ModStart> params . realm ) && data_eq_string ( * c1 , "kadmin" ) && ! data_eq_string ( * c2 , "history" ) ; <S2SV_ModEnd> fail_princ : if
```

Top-1:

```
<S2SV_ModStart> princ ) ; success = strncmp ( handle -> params. realm, realm -> data, realm -> length ) == 0 && strncmp ( "kadmin", c1 -> data, c1 -> length <S2SV_ModEnd> ) == 0
```

## row 240 — CWE-20 CVE-2020-12279 — clean

func 64 BPE, bug tại token 21, 2 đoạn sửa, target 78 BPE, token mới: `"git~1/foobar"`, CWE trong train: 519, giống ký tự: 0.827

**Nhãn:** `new_tokens` — bỏ #ifdef đúng nhưng thiếu dòng test mới với "git~1/foobar"

```c
CWE-20 void test_checkout_nasty__git_tilde1 ( void ) { <S2SV_StartBug> # ifdef GIT_WIN32 <S2SV_EndBug> test_checkout_fails ( "refs/heads/git_tilde1" , ".git/foobar" ) ; <S2SV_StartBug> # endif <S2SV_EndBug> }

```

Bản vá đúng:

```
<S2SV_ModStart> void ) { <S2SV_ModEnd> test_checkout_fails ( "refs/heads/git_tilde1" <S2SV_ModStart> ".git/foobar" ) ; test_checkout_fails ( "refs/heads/git_tilde1" , "git~1/foobar" ) ; <S2SV_ModEnd> } <S2SV_null> <S2SV_null>
```

Top-1:

```
<S2SV_ModStart> void ) { <S2SV_ModEnd> test_checkout_fails ( "refs/heads/git_tilde1" <S2SV_ModStart> ".git/foobar" ) ; <S2SV_ModEnd> } <S2SV_null> <S2SV_null>
```

## row 250 — CWE-404 CVE-2017-7472 — leaked

func 367 BPE, bug tại token 179, 1 đoạn sửa, target 13 BPE, token mới: `—`, CWE trong train: 34, giống ký tự: 0.145

**Nhãn:** `wrong_location` — bản vá rút gọn if (ret<0); top-1 viết lại cả switch ở chỗ khác

```c
…  = current_cred_xxx ( jit_keyring ) ; if ( reqkey_defl == KEY_REQKEY_DEFL_NO_CHANGE ) return old_setting ; new = prepare_creds ( ) ; if ( ! new ) return - ENOMEM ; switch ( reqkey_defl ) { case KEY_REQKEY_DEFL_THREAD_KEYRING : ret = install_thread_keyring_to_cred ( new ) ; if ( ret < 0 ) goto error ; goto set ; case KEY_REQKEY_DEFL_PROCESS_KEYRING : ret = install_process_keyring_to_cred ( new ) ; <S2SV_StartBug> if ( ret < 0 ) { <S2SV_EndBug> if ( ret != - EEXIST ) goto error ; ret = 0 ; } goto set ; case KEY_REQKEY_DEFL_DEFAULT : case KEY_REQKEY_DEFL_SESSION_KEYRING : case KEY_REQKEY_DEFL_USER_KEYRING : case KEY_REQKEY_DEFL_USER_SESSION_KEYRING : case KEY_REQKEY_DEFL_REQUESTOR_KEYRING : goto set ; case KEY_REQKEY_DEFL_NO_CHANGE : case KEY_REQKEY_DEFL_GROUP_KEYRING : default : ret = - EINVAL ; goto error ; } set : new -> jit_keyring = …
```

Bản vá đúng:

```
<S2SV_ModStart> < 0 ) goto error ; <S2SV_ModEnd> goto set ;
```

Top-1:

```
<S2SV_ModStart> ; if ( reqkey_defl == KEY_REQKEY_DEFL_NO_CHANGE ) goto error ; switch ( reqkey_defl ) { case KEY_REQKEY_DEFL_THREAD_KEYRING : case KEY_REQKEY_DEFL_PROCESS_KEYRING : ret = install_thread_keyring_to_cred ( new ) ; if ( ret < 0 ) goto error ; break ; case KEY_REQKEY_DEFL_USER_KEYRING : case KEY_REQKEY_DEFL_USER_SESSION_KEYRING : ret = install_user_keyring_to_cred ( new ) ; break ; case KEY_REQKEY_DEFL_REQUESTOR_KEYRING : ret = install_requestor_keyring_to_cred ( new ) ; break ; default : ret = - EINVAL ; goto error ; }
```

## row 281 — CWE-399 CVE-2011-1575 — clean

func 5014 BPE, bug tại token 1041 (**bị cắt**), 1 đoạn sửa, target 11 BPE, token mới: `flush_cmd`, CWE trong train: 236, giống ký tự: 0.017

**Nhãn:** `truncated` — lỗi ở token 1041/5014; top-1 sửa chỗ khác rồi lặp <S2SV_EndBug>

```c
… ed + 1023ULL ) / 1024ULL ) ) ; return ; } else if ( ! strcmp ( cmd , "syst" ) ) { antiidle ( ) ; addreply_noformat ( 215 , "UNIX<S2SV_blank>Type:<S2SV_blank>L8" ) ; goto wayout ; # ifdef WITH_TLS } else if ( enforce_tls_auth > 0 && ! strcmp ( cmd , "auth" ) && ! strcasecmp ( arg , "tls" ) ) { addreply_noformat ( 234 , "AUTH<S2SV_blank>TLS<S2SV_blank>OK." ) ; doreply ( ) ; if ( tls_cnx == NULL ) { <S2SV_StartBug> ( void ) tls_init_new_session ( ) ; <S2SV_EndBug> } goto wayout ; } else if ( ! strcmp ( cmd , "pbsz" ) ) { addreply_noformat ( tls_cnx == NULL ? 503 : 200 , "PBSZ=0" ) ; } else if ( ! strcmp ( cmd , "prot" ) ) { if ( tls_cnx == NULL ) { addreply_noformat ( 503 , MSG_PROT_BEFORE_PBSZ ) ; goto wayout ; } switch ( * arg ) { case 0 : addreply_noformat ( 503 , MSG_MISSING_ARG ) ; data_protection_level = CPL_NONE ; break ; case 'C' : if ( arg [ 1 ] = …
```

Bản vá đúng:

```
<S2SV_ModStart> NULL ) { flush_cmd ( ) ;
```

Top-1:

```
<S2SV_ModStart> narg ) { if ( n >= ( size_t ) INT_MAX ) die ( 421, LOG_WARNING, MSG_LINE_TOO_LONG ) ; <S2SV_ModStart> ++ ) { if ( n >= ( size_t ) INT_MAX ) die ( 421, LOG_WARNING, MSG_LINE_TOO_LONG ) ; <S2SV_ModStart> continue ; } <S2SV_ModEnd> } proc_ <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug> <S2SV_EndBug>
```

## row 337 — CWE-119 CVE-2016-1621 — clean

func 63 BPE, bug tại token 25, 2 đoạn sửa, target 26 BPE, token mới: `td`, CWE trong train: 1611, giống ký tự: 0.689

**Nhãn:** `new_tokens` — đoạn 2 cần trường mới cpi->td.mb

```c
CWE-119 void vp9_frame_init_quantizer ( VP9_COMP * cpi ) { <S2SV_StartBug> cpi -> zbin_mode_boost = 0 ; <S2SV_EndBug> <S2SV_StartBug> vp9_init_plane_quantizers ( cpi , & cpi -> mb ) ; <S2SV_EndBug> }

```

Bản vá đúng:

```
<S2SV_ModStart> cpi ) { <S2SV_ModEnd> vp9_init_plane_quantizers ( cpi <S2SV_ModStart> & cpi -> td .
```

Top-1:

```
<S2SV_ModStart> cpi ) { vp9_init_plane_quantizers <S2SV_ModEnd> ( cpi, <S2SV_ModStart> ; vp9_init_plane_quantizers ( <S2SV_ModEnd> cpi, &
```

## row 404 — CWE-59 CVE-2015-1335 — leaked

func 1718 BPE, bug tại token 149, 3 đoạn sửa, target 115 BPE, token mới: `"%r/proc/tty" safe_mount`, CWE trong train: 72, giống ký tự: 0.304

**Nhãn:** `new_tokens` — cần đường dẫn "%r/proc/tty" và hàm safe_mount

```c
…  struct lxc_conf * conf , int flags , struct lxc_handler * handler ) { int r ; size_t i ; static struct { int match_mask ; int match_flag ; const char * source ; const char * destination ; const char * fstype ; unsigned long flags ; const char * options ; } default_mounts [ ] = { { LXC_AUTO_PROC_MASK , LXC_AUTO_PROC_MIXED , "proc" , "%r/proc" , "proc" , MS_NODEV | MS_NOEXEC | MS_NOSUID , NULL } , <S2SV_StartBug> { LXC_AUTO_PROC_MASK , LXC_AUTO_PROC_MIXED , "%r/proc/sys/net" , "%r/proc/net" , NULL , MS_BIND , NULL } , <S2SV_EndBug> { LXC_AUTO_PROC_MASK , LXC_AUTO_PROC_MIXED , "%r/proc/sys" , "%r/proc/sys" , NULL , MS_BIND , NULL } , { LXC_AUTO_PROC_MASK , LXC_AUTO_PROC_MIXED , NULL , "%r/proc/sys" , NULL , MS_REMOUNT | MS_BIND | MS_RDONLY , NULL } , <S2SV_StartBug> { LXC_AUTO_PROC_MASK , LXC_AUTO_PROC_MIXED , "%r/proc/net" , "%r/proc/sys/net" , NULL , MS_MOVE , NULL } , <S2SV_EndBug> { LXC_AUTO_PROC_MASK , LXC_AUTO_PROC_MIX …
```

Bản vá đúng:

```
<S2SV_ModStart> , "%r/proc/sys/net" , "%r/proc/tty" <S2SV_ModEnd> , NULL , <S2SV_ModStart> , LXC_AUTO_PROC_MIXED , "%r/proc/tty" <S2SV_ModEnd> , "%r/proc/sys/net" , <S2SV_ModStart> ; r = safe_mount ( source , destination , default_mounts [ i ] . fstype , mflags , default_mounts [ i ] . options , conf -> rootfs . path ? conf -> rootfs . mount : NULL <S2SV_ModEnd> ) ; saved_errno
```

Top-1:

```
<S2SV_ModStart> ( LXC_AUTO_PROC_MASK, LXC_AUTO_PROC_MIXED, "%r/proc/sys/net" <S2SV_ModEnd>, "%r/proc/sys/net", <S2SV_ModStart> ( LXC_AUTO_PROC_MASK, LXC_AUTO_PROC_MIXED, "%r/proc/sys" <S2SV_ModEnd>, "%r/proc/sys/net", <S2SV_ModStart> ( LXC_AUTO_PROC_MASK, LXC_AUTO_PROC_MIXED, "%r/proc/sys" <S2SV_ModEnd>, "%r/proc/sys/net",
```

## row 419 — CWE-399 CVE-2015-1792 — leaked

func 360 BPE, bug tại token 42, 2 đoạn sửa, target 182 BPE, token mới: `cms_get_text_bio`, CWE trong train: 236, giống ký tự: 0.79

**Nhãn:** `multi_hunk_partial` — sinh đúng cms_get_text_bio nhưng giữ khối if/else cũ

```c
CWE-399 static int cms_copy_content ( BIO * out , BIO * in , unsigned int flags ) { unsigned char buf [ 4096 ] ; int r = 0 , i ; <S2SV_StartBug> BIO * tmpout = NULL ; <S2SV_EndBug> if ( out == NULL ) tmpout = BIO_new ( BIO_s_null ( ) ) ; else if ( flags & CMS_TEXT ) { <S2SV_StartBug> tmpout = BIO_new ( BIO_s_mem ( ) ) ; <S2SV_EndBug> BIO_set_mem_eof_return ( tmpout , 0 ) ; } else tmpout = out ; if ( ! tmpout ) { CMSerr ( CMS_F_CMS_COPY_CONTENT , ERR_R_MALLOC_FAILURE ) ; goto err ; } for ( ; ; ) { i = BIO_read ( in , buf , sizeof ( buf ) ) ; if ( i <= 0 ) { if ( BIO_method_t …
```

Bản vá đúng:

```
<S2SV_ModStart> BIO * tmpout ; tmpout = cms_get_text_bio ( out , flags ) ; if ( ! tmpout ) { CMSerr ( CMS_F_CMS_COPY_CONTENT , ERR_R_MALLOC_FAILURE ) ; goto err ; } for ( ; ; ) { i = BIO_read ( in , buf , sizeof ( buf ) ) ; if ( i <= 0 ) { if ( BIO_method_type ( in ) == BIO_TYPE_CIPHER ) { if ( ! BIO_get_cipher_status ( in ) ) goto err ; } if ( i < 0 ) goto err ; break ; } if ( tmpout && ( BIO_write ( tmpout , buf , i ) != i ) ) goto err ; } <S2SV_ModEnd> if ( flags <S2SV_ModStart> CMS_TEXT ) { <S2SV_ModEnd> if ( !
```

Top-1:

```
<S2SV_ModStart>, i ; BIO * tmpout ; tmpout = cms_get_text_bio ( out, flags ) ; if (! tmpout ) { CMSerr ( CMS_F_CMS_COPY_CONTENT, ERR_R_MALLOC_FAILURE ) ; goto err ; } if ( flags & CMS_TEXT ) { tmpout = BIO_new ( BIO_s_mem ( ) ) ; } else tmpout = out ; if (! tmpout ) { CMSerr ( CMS_F_CMS_COPY_CONTENT, ERR_R_MALLOC_FAILURE ) ; goto err ; } for ( ; ; ) { i = BIO_read ( in, buf, sizeof ( buf ) ) ; if ( i <= 0 ) { if ( BIO_method_type ( in ) == BIO_TYPE_CIPHER ) { if (! BIO_get_cipher_status ( in ) ) goto err ; break ; } if ( i < 0 ) goto err ; break ; } if ( tmpout && ( BIO_write ( tmpout, buf, i )!= i ) ) goto err ; } if ( flags & CMS_TEXT ) { if (! SM
```

## row 457 — CWE-119 CVE-2016-1621 — clean

func 426 BPE, bug tại token 30, 6 đoạn sửa, target 517 BPE, token mới: `CONFIG_VP9_HIGHBITDEPTH VP9_ENC_BORDER_IN_PIXELS assert height larger_dimensions memset new_dimensions new_img subsampling_x subsampling_y use_highbitdepth uv_crop_height uv_crop_width uv_height uv_width vpx_alloc_frame_buffer vpx_free_frame_buffer width y_crop_height y_crop_width`, CWE trong train: 1611, giống ký tự: 0.082

**Nhãn:** `multi_hunk_partial` — 6 đoạn, bản vá 517 BPE > giới hạn decoder 256

```c
CWE-119 int vp9_lookahead_push ( struct lookahead_ctx * ctx , YV12_BUFFER_CONFIG * src , <S2SV_StartBug> int64_t ts_start , int64_t ts_end , unsigned int flags ) { <S2SV_EndBug> struct lookahead_entry * buf ; # if USE_PARTIAL_COPY int row , col , active_end ; int mb_rows = ( src -> y_height + 15 ) >> 4 ; int mb_cols = ( src -> y_width + 15 ) >> 4 ; <S2SV_StartBug> # endif <S2SV_EndBug> if ( ctx -> sz + 1 + MAX_PRE_FRAMES > ctx -> max_sz ) return 1 ; ctx -> sz ++ ; buf = pop ( ctx , & ctx -> write_idx ) ; <S2SV_StartBug> # if USE_PARTIAL_COPY <S2SV_EndBug> <S2SV_StartBug> …
```

Bản vá đúng:

```
<S2SV_ModStart> int64_t ts_end , # if CONFIG_VP9_HIGHBITDEPTH int use_highbitdepth , # endif <S2SV_ModStart> ; # endif int width = src -> y_crop_width ; int height = src -> y_crop_height ; int uv_width = src -> uv_crop_width ; int uv_height = src -> uv_crop_height ; int subsampling_x = src -> subsampling_x ; int subsampling_y = src -> subsampling_y ; int larger_dimensions , new_dimensions ; <S2SV_ModStart> write_idx ) ; new_dimensions = width != buf -> img . y_crop_width || height != buf -> img . y_crop_height || uv_width != buf -> img . uv_crop_width || uv_height != buf -> img . uv_crop_height ; larger_dimensions = width > buf -> img . y_width || height > buf -> img . y_height || uv_width > buf -> img . uv_width || uv_height > buf -> img . uv_height ; assert ( ! larger_dimensions || new_dimensions ) ; <S2SV_ModStart> USE_PARTIAL_COPY if ( ! new_dimensions && <S2SV_ModStart> } else { # endif if ( larger_dimensions ) { YV12_BUFFER_CONFIG new_img ; memset ( & new_img , 0 , sizeof ( new_img ) ) ; if ( vpx_alloc_frame_buffer ( & new_img , width , height , subsampling_x , subsampling_y , # if CONFIG_VP9_HIGHBITDEPTH use_highbitdepth , # endif VP9_ENC_BORDER_IN_PIXELS , 0 ) ) return 1 ; vpx_free_frame_buffer ( & buf -> img ) ; buf -> img = new_img ; } else if ( new_dimensions ) { buf -> img . y_crop_width = src -> y_crop_width ; buf -> img . y_crop_height = src -> y_crop_height ; buf -> img . uv_crop_width = src -> uv_crop_width ; buf -> img . uv_crop_height = src -> uv_crop_height ; buf -> img . subsampling_x = src -> subsampling_x ; buf -> img . subsampling_y = src -> subsampling_y ; } <S2SV_ModStart> img ) ; # if USE_PARTIAL_COPY } <S2SV_ModEnd> # endif buf
```

Top-1:

```
<S2SV_ModStart> * src, <S2SV_ModEnd> unsigned int flags <S2SV_ModStart> >> 4 ; # endif # if CONFIG_VP9_HIGHBITDEPTH if ( flags & YV12_FLAG_HIGHBITDEPTH ) flags |= YV12_FLAG_HIGHBITDEPTH ; <S2SV_ModStart> write_idx ) ; <S2SV_ModEnd> if ( ctx <S2SV_ModStart> } else { vpx_copy_and_extend_frame <S2SV_ModEnd> ( src, <S2SV_ModStart> img ) ; } # else vpx_copy_and_extend_frame ( src, & buf -> img ) ; # endif # if CONFIG_VP9_HIGHBITDEPTH if ( flags & YV12_FLAG_HIGHBITDEPTH ) { for ( row = 0 ; row < mb_rows ; ++ row ) { if (! active_map [ active_end ] ) break ; active_end = col ; for ( ; active_end < mb_cols ; ++ active_end ) { vp9_copy_and_extend_frame ( src, & buf -> img, row << 4, 16, ( active_end - active_end ) << 4 ) ; active_map += mb_cols ; } else { vp9_copy_and_extend_frame ( src, & buf -> img, row << 4,
```

## row 532 — CWE-119 CVE-2016-5873 — leaked

func 502 BPE, bug tại token 147, 3 đoạn sửa, target 36 BPE, token mới: `softfail`, CWE trong train: 1611, giống ký tự: 0.791

**Nhãn:** `near_miss` — khác duy nhất tên nhãn goto (parse_scheme_end vs softfail) — tương đương ngữ nghĩa

```c
… state * state ) { size_t mb ; const char * tmp = state -> ptr ; do { switch ( * state -> ptr ) { case ':' : state -> url . scheme = & state -> buffer [ 0 ] ; state -> buffer [ state -> offset ++ ] = 0 ; return ++ state -> ptr ; case '0' : case '1' : case '2' : case '3' : case '4' : case '5' : case '6' : case '7' : case '8' : case '9' : case '+' : case '-' : case '.' : if ( state -> ptr == tmp ) { <S2SV_StartBug> return tmp ; <S2SV_EndBug> } case 'A' : case 'B' : case 'C' : case 'D' : case 'E' : case 'F' : case 'G' : case 'H' : case 'I' : case 'J' : case 'K' : case 'L' : case 'M' : case 'N' : case 'O' : case 'P' : case 'Q' : case 'R' : case 'S' : case 'T' : case 'U' : case 'V' : case 'W' : case 'X' : case 'Y' : case 'Z' : case 'a' : case 'b' : case 'c' : case 'd' : case 'e' : case 'f' : case 'g' : case 'h' : case 'i' : case 'j' : c …
```

Bản vá đúng:

```
<S2SV_ModStart> tmp ) { goto softfail <S2SV_ModEnd> ; } case <S2SV_ModStart> ) ) { goto softfail <S2SV_ModEnd> ; } state <S2SV_ModStart> end ) ; softfail : state -> offset = 0 ;
```

Top-1:

```
<S2SV_ModStart> tmp ) { goto parse_scheme_end <S2SV_ModEnd> ; } case <S2SV_ModStart> ) ) { goto parse_scheme_end <S2SV_ModEnd> ; } state <S2SV_ModStart> end ) ; parse_scheme_end : state -> offset = 0 ;
```

## row 613 — CWE-476 CVE-2021-30219 — clean

func 272 BPE, bug tại token 102, 1 đoạn sửa, target 12 BPE, token mới: `—`, CWE trong train: 289, giống ký tự: 0.255

**Nhãn:** `wrong_strategy` — đúng vị trí, thêm check rspfile thay vì if (!val) continue

```c
CWE-476 static void parserule ( struct scanner * s , struct environment * env ) { struct rule * r ; char * var ; struct evalstring * val ; bool hascommand = false , hasrspfile = false , hasrspcontent = false ; r = mkrule ( scanname ( s ) ) ; scannewline ( s ) ; while ( scanindent ( s ) ) { var = scanname ( s ) ; parselet ( s , & val ) ; <S2SV_StartBug> ruleaddvar ( r , var , val ) ; <S2SV_EndBug> if ( strcmp ( var , "command" ) == 0 ) hascommand = true ; else if ( strcmp ( var , "rspfile" ) == 0 ) hasrspfile = true ; else if ( strcmp ( var , "rspfile_content" ) == 0 ) hasrspcontent = true ; } if ( ! hascommand ) fatal ( "rule<S2SV_blank>\'%s\'<S2SV_blank>has<S2SV_blank>no<S2SV_blank>command" , r -> name ) ; if ( hasrspfile != hasrspcontent ) fatal ( "rule<S2SV_blank>\'%s\'<S2SV_blank>has< …
```

Bản vá đúng:

```
<S2SV_ModStart> , val ) ; if ( ! val ) continue
```

Top-1:

```
<S2SV_ModStart> val ) ; if (! strcmp ( var, "rspfile" ) ) fatal ( "rule <S2SV_blank> \'%s\' <S2SV_blank> has <S2SV_blank> rspfile <S2SV_blank> and <S2SV_blank> no <S2SV_blank> rspfile_content <S2SV_blank> or <S2SV_blank> vice <S2SV_blank> versa", r -> name )
```

## row 728 — CWE-125 CVE-2015-8958 — leaked

func 3903 BPE, bug tại token 161, 9 đoạn sửa, target 598 BPE, token mới: `—`, CWE trong train: 687, giống ký tự: 0.137

**Nhãn:** `multi_hunk_partial` — 9 đoạn, 598 BPE; chỉ đoạn đầu đúng

```c
… ine RMT_RAW 2 # define RT_STANDARD 1 # define RT_ENCODED 2 # define RT_FORMAT_RGB 3 typedef struct _SUNInfo { unsigned int magic , width , height , depth , length , type , maptype , maplength ; } SUNInfo ; Image * image ; int bit ; MagickBooleanType status ; MagickSizeType number_pixels ; register Quantum * q ; register ssize_t i , x ; register unsigned char * p ; size_t bytes_per_line , extent , <S2SV_StartBug> height , <S2SV_EndBug> length ; ssize_t count , y ; SUNInfo sun_info ; unsigned char * sun_data , * sun_pixels ; assert ( image_info != ( const ImageInfo * ) NULL ) ; assert ( image_info -> signature == MagickSignature ) ; if ( image_info -> debug != MagickFalse ) ( void ) LogMagickEvent ( TraceEvent , GetMagickModule ( ) , "%s" , image_info -> filename ) ; assert ( exception != ( ExceptionInfo * ) NULL ) ; assert ( ex …
```

Bản vá đúng:

```
<S2SV_ModStart> extent , height <S2SV_ModEnd> ; ssize_t count <S2SV_ModStart> PseudoClass ) { for ( y = 0 ; y < ( ssize_t ) image -> rows ; y ++ ) { q = QueueAuthenticPixels ( image , 0 , y , <S2SV_ModEnd> image -> columns <S2SV_ModStart> image -> columns , 1 , exception ) ; if ( q == ( Quantum * ) NULL ) break ; for ( x = 0 ; x < ( ssize_t ) <S2SV_ModEnd> image -> columns <S2SV_ModStart> image -> columns ; x ++ ) { SetPixelIndex ( image , * p ++ , q ) ; q += GetPixelChannels ( image ) ; } if ( ( <S2SV_ModEnd> image -> columns <S2SV_ModStart> % 2 ) != 0 ) p ++ ; if ( SyncAuthenticPixels ( image , exception ) == MagickFalse ) break ; if ( image -> previous == ( Image * ) NULL ) { status = SetImageProgress ( image , LoadImageTag , ( MagickOffsetType ) y , image -> rows ) ; if ( status == MagickFalse ) break ; } } } else { size_t bytes_per_pixel ; bytes_per_pixel = 3 ; if ( image -> alpha_trait != UndefinedPixelTrait ) bytes_per_pixel ++ ; if ( bytes_per_line == 0 ) bytes_per_line = bytes_per_pixel * image -> columns <S2SV_ModEnd> ; for ( <S2SV_ModStart> ++ ) { if ( image -> alpha_trait != UndefinedPixelTrait ) SetPixelAlpha ( image , ScaleCharToQuantum ( <S2SV_ModEnd> * p ++ <S2SV_ModStart> * p ++ ) <S2SV_ModStart> q ) ; if ( sun_info . type == RT_STANDARD ) { SetPixelBlue ( image , ScaleCharToQuantum ( * p ++ ) , q ) ; SetPixelGreen ( image , ScaleCharToQuantum ( * p ++ ) , q ) ; SetPixelRed ( image , ScaleCharToQuantum ( * p ++ ) , q ) ; } else { SetPixelRed ( image , ScaleCharToQuantum ( * p ++ ) , q ) ; SetPixelGreen ( image , ScaleCharToQuantum ( * p ++ ) , q ) ; SetPixelBlue ( image , ScaleCharToQuantum ( * p ++ ) , q ) ; } if ( image -> colors != 0 ) { SetPixelRed ( image , ClampToQuantum ( image -> colormap [ ( ssize_t ) GetPixelRed ( image , q ) ] . red ) , q ) ; SetPixelGreen ( image , ClampToQuantum ( image -> colormap [ ( ssize_t ) GetPixelGreen ( image , q ) ] . green ) , q ) ; SetPixelBlue ( image , ClampToQuantum ( image -> colormap [ ( ssize_t ) GetPixelBlue ( image , q ) ] . blue ) , q ) ; } <S2SV_ModStart> if ( ( <S2SV_ModEnd> ( bytes_per_pixel *
```

Top-1:

```
<S2SV_ModStart> extent, height <S2SV_ModEnd> ; ssize_t count <S2SV_ModStart> "UnableToReadImageData" ) ; bytes_per_line = sun_info. width * sun_info. depth ; height = sun_info. height * sun_info. depth ; <S2SV_ModStart> "MemoryAllocationFailed" ) ; if ( bytes_per_line > GetBlobSize ( image ) ) ThrowReaderException ( CorruptImageError, "InsufficientImageDataInFile" ) ; <S2SV_ModStart> "MemoryAllocationFailed" ) ; bytes_per_line = sun_info. width * sun_info. depth ; if ( bytes_per_line > GetBlobSize ( image ) ) ThrowReaderException ( CorruptImageError, "InsufficientImageDataInFile" ) ; <S2SV_ModStart> "MemoryAllocationFailed" ) ; if ( bytes_per_line > GetBlobSize ( image ) ) ThrowReaderException ( CorruptImageError, "InsufficientImageDataInFile" ) ; <S2SV_ModStart> "MemoryAllocationFailed" ) ; bytes_per_line = sun_info. height * sun_info. depth * sun_info. length ; if ( bytes_per_line > GetBlobSize ( image ) ) ThrowReaderException ( CorruptImageError, "Ins
```

## row 1025 — CWE-20 CVE-2016-5355 — leaked

func 1072 BPE, bug tại token 89, 3 đoạn sửa, target 124 BPE, token mới: `"LEN=%9d" "toshiba:<S2SV_blank>packet<S2SV_blank>header<S2SV_blank>has<S2SV_blank>a<S2SV_blank>negative<S2SV_blank>packet<S2SV_blank>length"`, CWE trong train: 519, giống ký tự: 0.993

**Nhãn:** `near_miss` — gần như trùng; lệch %9u vs %9d và cách khai báo — không tương đương hoàn toàn

```c
CWE-20 static gboolean parse_toshiba_packet ( FILE_T fh , struct wtap_pkthdr * phdr , Buffer * buf , int * err , gchar * * err_info ) { union wtap_pseudo_header * pseudo_header = & phdr -> pseudo_header ; char line [ TOSHIBA_LINE_LENGTH ] ; int num_items_scanned ; <S2SV_StartBug> guint pkt_len ; <S2SV_EndBug> int pktnum , hr , min , sec , csec ; char channel [ 10 ] , direction [ 10 ] ; int i , hex_lines ; guint8 * pd ; if ( file_gets ( line , TOSHIBA_LINE_LENGTH , fh ) == NULL ) { * err = file_error ( fh , err_info ) ; if ( * err == 0 ) { * err = WTAP_ERR_SHORT_READ ; } return FALSE ; } num_items_scanned = sscanf ( line , "%9d]<S2SV_blank>%2d:%2d:%2d.%9d<S2SV_blank>%9s<S2SV_blank>%9s" , & pktnum , & h …
```

Bản vá đúng:

```
<S2SV_ModStart> int num_items_scanned ; int pkt_len , <S2SV_ModEnd> pktnum , hr <S2SV_ModStart> + 64 , "LEN=%9d" <S2SV_ModEnd> , & pkt_len <S2SV_ModStart> g_strdup ( "toshiba:<S2SV_blank>OFFSET<S2SV_blank>line<S2SV_blank>doesn\'t<S2SV_blank>have<S2SV_blank>valid<S2SV_blank>LEN<S2SV_blank>item" ) ; return FALSE ; } if ( pkt_len < 0 ) { * err = WTAP_ERR_BAD_FILE ; * err_info = g_strdup ( "toshiba:<S2SV_blank>packet<S2SV_blank>header<S2SV_blank>has<S2SV_blank>a<S2SV_blank>negative<S2SV_blank>packet<S2SV_blank>length"
```

Top-1:

```
<S2SV_ModStart> int num_items_scanned ; int pkt_len ; int <S2SV_ModEnd> pktnum, hr <S2SV_ModStart> + 64, "LEN=%9u" <S2SV_ModEnd>, & pkt_len <S2SV_ModStart> g_strdup ( "toshiba: <S2SV_blank> OFFSET <S2SV_blank> line <S2SV_blank> doesn\'t <S2SV_blank> have <S2SV_blank> valid <S2SV_blank> LEN <S2SV_blank> item" ) ; return FALSE ; } if ( pkt_len < 0 ) { * err = WTAP_ERR_BAD_FILE ; * err_info = g_strdup ( "toshiba: <S2SV_blank> packet <S2SV_blank> header <S2SV_blank> has <S2SV_blank> a <S2SV_blank> negative <S2SV_blank> packet <S2SV_blank> length"
```

## row 1056 — CWE-200 CVE-2017-0555 — clean

func 1439 BPE, bug tại token 800 (**bị cắt**), 1 đoạn sửa, target 11 BPE, token mới: `—`, CWE trong train: 286, giống ký tự: 0.103

**Nhãn:** `truncated` — lỗi ở token 800; top-1 sinh điều kiện lặp vô nghĩa

```c
… se SLICE_NAL : DEBUG_THREADS_PRINTF ( "Decoding<S2SV_blank><S2SV_blank>a<S2SV_blank>slice<S2SV_blank>NAL\\n" ) ; if ( ! ps_dec -> i4_decode_header ) { if ( ps_dec -> i4_header_decoded == 3 ) { ps_dec -> u4_slice_start_code_found = 1 ; ih264d_rbsp_to_sodb ( ps_dec -> ps_bitstrm ) ; i_status = ih264d_parse_decode_slice ( ( UWORD8 ) ( u1_nal_unit_type == IDR_SLICE_NAL ) , u1_nal_ref_idc , ps_dec ) ; <S2SV_StartBug> if ( ( ps_dec -> u4_first_slice_in_pic != 0 ) && <S2SV_EndBug> ( ( ps_dec -> ps_dec_err_status -> u1_err_flag & REJECT_CUR_PIC ) == 0 ) ) { ps_dec -> u4_first_slice_in_pic = 1 ; } if ( i_status != OK ) { return i_status ; } } else { H264_DEC_DEBUG_PRINT ( "\\nSlice<S2SV_blank>NAL<S2SV_blank>Supplied<S2SV_blank>but<S2SV_blank>no<S2SV_blank>header<S2SV_blank>has<S2SV_blank>been<S2SV_blank>supplied\\n" ) ; } } break ; case SEI_NAL : if ( ! ps_dec -> i4_decode_h …
```

Bản vá đúng:

```
<S2SV_ModStart> ; if ( <S2SV_ModEnd> i_status != OK
```

Top-1:

```
<S2SV_ModStart> u2_nal_ref_idc ) ; if ( ( ps_dec -> u2_total_mbs_coded == 0 ) || ( ( ps_dec -> u2_total_mbs_coded > ps_dec -> u4_max_mbs_coded ) || ( ( u1_nal_unit_type > IDR_SLICE_NAL ) && ( u1_nal_ref_idc > ps_dec -> u4_max_mbs_coded ) ) ) || ( u1_nal_ref_idc_coded == 0 ) || ( ( ps_dec -> u2_total_mbs_coded > ps_dec -> u4_max_mbs_coded ) || ( ( u1_nal_unit_type > IDR_SLICE_NAL ) && ( u1_nal_ref_idc > ps_dec -> u4_max_mbs_coded ) ) ) || ( u1_nal_ref_idc_coded == 0 ) || ( u1_nal_ref_idc_coded == 0 ) && ( u1_
```

## row 1096 — CWE-119 CVE-2018-20762 — leaked

func 12327 BPE, bug tại token 5529 (**bị cắt**), 6 đoạn sửa, target 241 BPE, token mới: `"Input<S2SV_blank>url<S2SV_blank>%s<S2SV_blank>is<S2SV_blank>too<S2SV_blank>long,<S2SV_blank>truncating<S2SV_blank>to<S2SV_blank>%d<S2SV_blank>chars.\\n" strlen strncpy`, CWE trong train: 1611, giống ký tự: 0.4

**Nhãn:** `truncated` — lỗi ở token 5529/12327; top-1 vẫn đoán ý strlen/strncpy (leaked) nhưng lặp

```c
… " , "RTIRefreshPeriod" , "200" ) ; } UpdateRTInfo ( "At<S2SV_blank>GPAC<S2SV_blank>load<S2SV_blank>time\\n" ) ; } Run = 1 ; if ( dump_mode ) { if ( ! nb_times ) { times [ 0 ] = 0 ; nb_times ++ ; } ret_val = dump_file ( url_arg , out_arg , dump_mode , fps , forced_width , forced_height , scale , times , nb_times ) ; Run = 0 ; } else if ( views ) { } else if ( ! gui_mode && url_arg ) { char * ext ; <S2SV_StartBug> strcpy ( the_url , url_arg ) ; <S2SV_EndBug> ext = strrchr ( the_url , '.' ) ; if ( ext && ( ! stricmp ( ext , ".m3u" ) || ! stricmp ( ext , ".pls" ) ) ) { GF_Err e = GF_OK ; fprintf ( stderr , "Opening<S2SV_blank>Playlist<S2SV_blank>%s\\n" , the_url ) ; strcpy ( pl_path , the_url ) ; if ( ! strncmp ( "http:" , the_url , 5 ) ) { GF_DownloadSession * sess = gf_dm_sess_new ( term -> downloader , the_url , GF_NETIO_SESSION_NOT_THREADED , NULL  …
```

Bản vá đúng:

```
<S2SV_ModStart> * ext ; if ( strlen ( url_arg ) >= sizeof ( the_url ) ) { fprintf ( stderr , "Input<S2SV_blank>url<S2SV_blank>%s<S2SV_blank>is<S2SV_blank>too<S2SV_blank>long,<S2SV_blank>truncating<S2SV_blank>to<S2SV_blank>%d<S2SV_blank>chars.\\n" , url_arg , ( int ) ( sizeof ( the_url ) - 1 ) ) ; strncpy ( the_url , url_arg , sizeof ( the_url ) - 1 ) ; the_url [ sizeof ( the_url ) - 1 ] = 0 ; } else { <S2SV_ModStart> url_arg ) ; } <S2SV_ModStart> ! e ) { strncpy <S2SV_ModEnd> ( the_url , <S2SV_ModStart> ( sess ) , sizeof ( the_url ) - 1 ) ; the_url [ sizeof ( the_cfg ) - 1 ] = 0 ; } <S2SV_ModEnd> gf_dm_sess_del ( sess <S2SV_ModStart> str ) { strncpy <S2SV_ModEnd> ( the_url , <S2SV_ModStart> , "MP4Client<S2SV_blank>" GPAC_FULL_VERSION , sizeof ( the_url ) - 1 ) ; the_url [ sizeof ( the_url ) - 1 ] = 0 <S2SV_ModEnd> ; gf_term_connect (
```

Top-1:

```
<S2SV_ModStart> ; if ( strlen ( url_arg ) >= sizeof ( the_url ) ) { strncpy ( the_url, url_arg, sizeof ( the_url ) - 1 ) ; strncpy ( the_url [ sizeof ( the_url ) - 1 ], sizeof ( the_url ) - 1 ) ; strncpy ( the_url [ sizeof ( the_url ) - 1 ], sizeof ( the_url ) - 1 ) ; the_url [ sizeof ( the_url ) - 1 ] = 0 ; } else if ( strlen ( url_arg ) >= sizeof ( the_url ) ) { strncpy ( the_url, url_arg, sizeof ( the_url ) - 1 ) ; strncpy ( the_url [ sizeof ( the_url ) - 1 ], sizeof ( the_url ) - 1 ) ) ; the_url [ sizeof ( the_url ) - 1 ] = 0 ; } else if ( strlen ( url_arg ) >= sizeof ( the_url ) ) { strncpy ( the_url, url_arg, sizeof ( the_url ) - 1 ) ; the_url [ sizeof ( the_url ) - 1 ] =
```

## row 1097 — CWE-125 CVE-2019-19275 — clean

func 174 BPE, bug tại token 27, 1 đoạn sửa, target 10 BPE, token mới: `—`, CWE trong train: 687, giống ký tự: 0.252

**Nhãn:** `wrong_strategy` — bản vá chỉ xoá _Py_IDENTIFIER; top-1 viết lại thân hàm, thêm Py_DECREF sai

```c
CWE-125 static int add_attributes ( PyTypeObject * type , char * * attrs , int num_fields ) { <S2SV_StartBug> int i , result ; <S2SV_EndBug> _Py_IDENTIFIER ( _attributes ) ; PyObject * s , * l = PyTuple_New ( num_fields ) ; if ( ! l ) return 0 ; for ( i = 0 ; i < num_fields ; i ++ ) { s = PyUnicode_FromString ( attrs [ i ] ) ; if ( ! s ) { Py_DECREF ( l ) ; return 0 ; } PyTuple_SET_ITEM ( l , i , s ) ; } result = _PyObject_SetAttrId ( ( PyObject * ) type , & PyId__attributes , l ) >= 0 ; Py_DECREF ( l ) ; return result ; }

```

Bản vá đúng:

```
<S2SV_ModStart> i , result <S2SV_ModEnd> ; PyObject *
```

Top-1:

```
<S2SV_ModStart>, result ; _Py_IDENTIFIER ( _attributes ) ; PyUnicodeObject * s ; PyObject * l ; if ( num_fields < 0 ) { return 0 ; } Py_DECREF ( l ) ; for ( i = 0 ; i < num_fields ; i ++ ) { s = PyUnicode_FromString ( attrs [ i ] ) ; if (! s ) { Py_DECREF ( l ) ; return 0 ; } PyTuple_SET_ITEM ( l, i, s ) ; }
```

## row 1105 — CWE-476 CVE-2011-3637 — clean

func 80 BPE, bug tại token 48, 1 đoạn sửa, target 16 BPE, token mới: `IS_ERR`, CWE trong train: 289, giống ký tự: 0.611

**Nhãn:** `degenerate` — top-1 không thêm gì (bản vá rỗng); cần guard !IS_ERR(vma)

```c
CWE-476 static void m_stop ( struct seq_file * m , void * v ) { struct proc_maps_private * priv = m -> private ; struct vm_area_struct * vma = v ; <S2SV_StartBug> vma_stop ( priv , vma ) ; <S2SV_EndBug> if ( priv -> task ) put_task_struct ( priv -> task ) ; }

```

Bản vá đúng:

```
<S2SV_ModStart> = v ; if ( ! IS_ERR ( vma ) )
```

Top-1:

```
<S2SV_ModStart> = v ; <S2SV_ModEnd> if ( priv
```

## row 1141 — CWE-20 CVE-2021-26788 — clean

func 410 BPE, bug tại token 173, 1 đoạn sửa, target 14 BPE, token mới: `interface`, CWE trong train: 519, giống ký tự: 0.889

**Nhãn:** `near_miss` — cùng câu lệnh chèn ở cùng vị trí; chỉ khác token ngữ cảnh ở ranh giới đoạn

```c
… t -> eventMask = SOCKET_EVENT_RX_READY ; osResetEvent ( & socket -> event ) ; osReleaseMutex ( & netMutex ) ; osWaitForEvent ( & socket -> event , socket -> timeout ) ; osAcquireMutex ( & netMutex ) ; } } if ( socket -> receiveQueue != NULL ) { queueItem = socket -> receiveQueue ; message -> length = netBufferRead ( message -> data , queueItem -> buffer , queueItem -> offset , message -> size ) ; <S2SV_StartBug> message -> srcIpAddr = queueItem -> srcIpAddr ; <S2SV_EndBug> message -> srcPort = queueItem -> srcPort ; message -> destIpAddr = queueItem -> destIpAddr ; message -> ttl = queueItem -> ancillary . ttl ; # if ( ETH_SUPPORT == ENABLED ) message -> srcMacAddr = queueItem -> ancillary . srcMacAddr ; message -> destMacAddr = queueItem -> ancillary . destMacAddr ; # endif # if ( ETH_PORT_TAGGING_SUPPORT == ENABLED ) message -> switchPort = queueItem -> ancillary …
```

Bản vá đúng:

```
<S2SV_ModStart> ; message -> interface = queueItem -> interface ; message ->
```

Top-1:

```
<S2SV_ModStart> size ) ; message -> interface = queueItem -> interface ;
```

## row 1203 — CWE-78 CVE-2019-16718 — leaked

func 2660 BPE, bug tại token 2193 (**bị cắt**), 2 đoạn sửa, target 59 BPE, token mới: `"\\"k<S2SV_blank>bin/pe/%s/%d=%s.%s\\"\\n" "\\"k<S2SV_blank>bin/pe/%s/%d=%s\\"\\n"`, CWE trong train: 25, giống ký tự: 0.236

**Nhãn:** `truncated` — lỗi ở token 2193; top-1 sinh khối printf không liên quan

```c
… r_bin_cur ( r -> bin ) ; plugin = r_bin_file_cur_plugin ( binfile ) ; if ( plugin && plugin -> name ) { if ( r_str_startswith ( plugin -> name , "pe" ) ) { char * module = strdup ( r_symbol_name ) ; char * p = strstr ( module , ".dll_" ) ; if ( p && strstr ( module , "imp." ) ) { char * symname = __filterShell ( p + 5 ) ; char * m = __filterShell ( module ) ; * p = 0 ; if ( r -> bin -> prefix ) { <S2SV_StartBug> r_cons_printf ( "k<S2SV_blank>bin/pe/%s/%d=%s.%s\\n" , <S2SV_EndBug> module , symbol -> ordinal , r -> bin -> prefix , symname ) ; } else { <S2SV_StartBug> r_cons_printf ( "k<S2SV_blank>bin/pe/%s/%d=%s\\n" , <S2SV_EndBug> module , symbol -> ordinal , symname ) ; } free ( symname ) ; free ( m ) ; } free ( module ) ; } } } else { const char * bind = symbol -> bind ? symbol -> bind : "NONE" ; const char * type = symbol -> type ? symbol -> type : "NONE" ; const char * …
```

Bản vá đúng:

```
<S2SV_ModStart> { r_cons_printf ( "\\"k<S2SV_blank>bin/pe/%s/%d=%s.%s\\"\\n" <S2SV_ModEnd> , module , <S2SV_ModStart> { r_cons_printf ( "\\"k<S2SV_blank>bin/pe/%s/%d=%s\\"\\n" <S2SV_ModEnd> , module ,
```

Top-1:

```
<S2SV_ModStart> { r_cons_printf ( "\\n" ) ; } else if ( IS_MODE_RAD ( mode ) ) { r_cons_printf ( "fs <S2SV_blank> exports\\n" ) ; } else if ( IS_MODE_NORMAL ( mode ) ) { r_cons_printf ( "fs <S2SV_blank> symbols\\n" ) ; } else if ( IS_MODE_SET ( mode ) ) { r_flag_space_set ( r -> flags, R_FLAGS_FS_SYMBOLS ) ; } else if ( IS_MODE_RAD ( mode ) ) { r_cons_printf ( "fs <S2SV_blank> symbols\\n" ) ; } else if ( IS_MODE_NORMAL ( mode ) ) { r_cons_printf ( "fs <S2SV_blank> symbols\\n" ) ; } } else if ( IS_MODE_SET ( mode ) ) { r_flag_space_set ( r -> flags, R_FLAGS_FS_SYMBOLS ) ; } else if (! exponly ) { if ( IS_MODE_RAD ( mode ) ) { r_cons_printf ( "fs <S2SV_blank> symbols\\n" ) ; } else if ( IS_MODE_NORMAL ( mode ) ) { r_
```

## row 1223 — CWE-189 CVE-2014-2669 — clean

func 336 BPE, bug tại token 55, 3 đoạn sửa, target 40 BPE, token mới: `TXID_SNAPSHOT_MAX_NXIP`, CWE trong train: 171, giống ký tự: 0.31

**Nhãn:** `new_tokens` — cần hằng TXID_SNAPSHOT_MAX_NXIP; top-1 tự chế check độ dài khác

```c
CWE-189 Datum txid_snapshot_recv ( PG_FUNCTION_ARGS ) { StringInfo buf = ( StringInfo ) PG_GETARG_POINTER ( 0 ) ; TxidSnapshot * snap ; txid last = 0 ; int nxip ; int i ; <S2SV_StartBug> int avail ; <S2SV_EndBug> int expect ; txid xmin , xmax ; nxip = pq_getmsgint ( buf , 4 ) ; <S2SV_StartBug> avail = buf -> len - buf -> cursor ; <S2SV_EndBug> expect = 8 + 8 + nxip * 8 ; <S2SV_StartBug> if ( nxip < 0 || nxip > avail || expect > avail ) <S2SV_EndBug> goto bad_format ; xmin = pq_getmsgint64 ( buf ) ; xmax = pq_getmsgint64 ( buf ) ; if ( xmin == 0 || xmax == 0 || xmin > xmax || xmax > MAX_TXID ) goto bad_for …
```

Bản vá đúng:

```
<S2SV_ModStart> int i ; <S2SV_ModEnd> txid xmin , <S2SV_ModStart> 4 ) ; <S2SV_ModEnd> if ( nxip <S2SV_ModStart> || nxip > TXID_SNAPSHOT_MAX_NXIP <S2SV_ModEnd> ) goto bad_format
```

Top-1:

```
<S2SV_ModStart> int i ; size_t <S2SV_ModEnd> avail ; int <S2SV_ModStart> buf -> cursor ; size_t len <S2SV_ModEnd> ; nxip = <S2SV_ModStart> 4 ) ; len <S2SV_ModEnd> = buf -> <S2SV_ModStart> buf -> cursor ; if ( len < ( 8 + 8 + nxip * 8 ) ) goto bad_format ; expect = 8 + 8 + nxip * 8 ; if ( len < ( 8 + 8 + nxip * 8 ) ) goto bad_format ; xmin = pq_getmsgint64 ( buf ) ; xmax = pq_getmsgint64 ( buf ) ; if ( xmin == 0 || xmin == 0 || xmax == 0 || xmax > MAX_TXID ) goto bad_format ; snap = palloc ( TXID_SNAPSHOT_SIZE ( nxip ) ) ; for ( i = 0 ; i < nxip ; i ++ ) { txid cur ; if ( cur <= last || cur < xmin || cur >= xmax ) goto bad_format ; snap -> xip [ i ] = 0 ; last = cur ; }
```

## row 1246 — CWE-918 CVE-2017-7272 — leaked

func 313 BPE, bug tại token 65, 9 đoạn sửa, target 188 BPE, token mới: `10 e strtol`, CWE trong train: 2, giống ký tự: 0.529

**Nhãn:** `multi_hunk_partial` — 9 đoạn, vài đoạn đầu đúng, thiếu strtol; CWE-918 chỉ 2 mẫu train

```c
CWE-918 static inline char * parse_ip_address_ex ( const char * str , size_t str_len , int * portno , int get_err , zend_string * * err ) { char * colon ; char * host = NULL ; # ifdef HAVE_IPV6 <S2SV_StartBug> char * p ; <S2SV_EndBug> if ( * ( str ) == '[' && str_len > 1 ) { <S2SV_StartBug> p = memchr ( str + 1 , ']' , str_len - 2 ) ; <S2SV_EndBug> if ( ! p || * ( p + 1 ) != ':' ) { if ( get_err ) { * err = strpprintf ( 0 , "Failed<S2SV_blank>to<S2SV_blank>parse<S2SV_blank>IPv6<S2SV_blank>address<S2SV_blank>\\"%s\\"" , str ) ; } return NULL ; } <S2SV_StartBug> * portno = atoi ( p + 2 ) ; <S2SV_EndBug> return estrndup ( str + 1 …
```

Bản vá đúng:

```
<S2SV_ModStart> # ifdef HAVE_IPV6 <S2SV_ModEnd> if ( * <S2SV_ModStart> 1 ) { char * <S2SV_ModStart> - 2 ) , * e = NULL <S2SV_ModStart> * portno = strtol <S2SV_ModEnd> ( p + <S2SV_ModStart> p + 2 , & e , 10 ) ; if ( e && * e ) { if ( get_err ) { * err = strpprintf ( 0 , "Failed<S2SV_blank>to<S2SV_blank>parse<S2SV_blank>address<S2SV_blank>\\"%s\\"" , str ) ; } return NULL ; } <S2SV_ModEnd> return estrndup ( <S2SV_ModStart> colon ) { char * e = NULL ; <S2SV_ModStart> * portno = strtol ( colon + 1 , & e , 10 ) ; if ( ! e || ! * e ) { return <S2SV_ModEnd> estrndup ( str <S2SV_ModStart> ) ; } } <S2SV_ModEnd> if ( get_err <S2SV_ModStart> NULL ; } <S2SV_ModEnd> <S2SV_null> <S2SV_null> <S2SV_null>
```

Top-1:

```
<S2SV_ModStart> # ifdef HAVE_IPV6 <S2SV_ModEnd> if ( * <S2SV_ModStart> 1 ) { char * <S2SV_ModStart> p = memchr <S2SV_ModEnd> ( str + <S2SV_ModStart> - 2 ) ; if ( p ) { if ( get_err ) { * err = strpprintf ( 0, "Failed <S2SV_blank> to <S2SV_blank> parse <S2SV_blank> address <S2SV_blank> \\"%s\\"", str ) ; } return NULL ; } <S2SV_ModEnd> return estrndup ( <S2SV_ModStart> colon ) { if ( get_err ) { * err = strpprintf ( 0, "Failed <S2SV_blank> to <S2SV_blank> parse <S2SV_blank> address <S2SV_blank> \\"%s\\"", str ) ; } return NULL ; } <S2SV_ModEnd> host = estrndup <S2SV_ModStart> colon ) { if ( get_err ) { * err = strpprintf ( 0, "Failed <S2SV_blank> to <S2SV_blank> parse <S2SV_blank> address <S2SV_blank> \\"%s\\"", str ) ; } return NULL ; } <S2SV_ModEnd> } # endif
```

## row 1439 — CWE-362 CVE-2015-5232 — leaked

func 561 BPE, bug tại token 19, 7 đoạn sửa, target 209 BPE, token mới: `c_path cleanup fe_hdl pm_hdl sm_hdl unlink`, CWE trong train: 236, giống ký tự: 0.58

**Nhãn:** `multi_hunk_partial` — 5 đoạn goto cleanup đúng, thiếu khối cleanup/unlink cuối

```c
CWE-362 int main ( int argc , char * argv [ ] ) { <S2SV_StartBug> p_fm_config_conx_hdlt hdl ; <S2SV_EndBug> int instance = 0 ; fm_mgr_config_errno_t res ; char * rem_addr = NULL ; char * community = "public" ; char Opts [ 256 ] ; int arg ; char * command ; int i ; strcpy ( Opts , "i:d:h-" ) ; while ( ( arg = getopt ( argc , argv , Opts ) ) != EOF ) { switch ( arg ) { case 'h' : case '-' : usage ( argv [ 0 ] ) ; return ( 0 ) ; case 'i' : instance = atol ( optarg ) ; break ; case 'd' : rem_addr = optarg  …
```

Bản vá đúng:

```
<S2SV_ModStart> { p_fm_config_conx_hdlt hdl = NULL <S2SV_ModStart> ) ; goto cleanup <S2SV_ModEnd> ; } if <S2SV_ModStart> ) ; goto cleanup <S2SV_ModEnd> ; } for <S2SV_ModStart> 0 ) { res = <S2SV_ModEnd> commandList [ i <S2SV_ModStart> ] ) ; goto cleanup ; <S2SV_ModStart> - 1 ; cleanup : if ( hdl ) { if ( hdl -> sm_hdl ) { if ( hdl -> sm_hdl -> c_path [ 0 ] ) unlink ( hdl -> sm_hdl -> c_path ) ; } if ( hdl -> pm_hdl ) { if ( hdl -> pm_hdl -> c_path [ 0 ] ) unlink ( hdl -> pm_hdl -> c_path ) ; } if ( hdl -> fe_hdl ) { if ( hdl -> fe_hdl -> c_path [ 0 ] ) unlink ( hdl -> fe_hdl -> c_path ) ; } <S2SV_ModEnd> free ( hdl <S2SV_ModStart> hdl ) ; }
```

Top-1:

```
<S2SV_ModStart> { p_fm_config_conx_hdlt hdl = NULL <S2SV_ModStart> ) ; goto cleanup <S2SV_ModEnd> ; } if <S2SV_ModStart> ) ; goto cleanup <S2SV_ModEnd> ; } for <S2SV_ModStart> 0 ) { res = <S2SV_ModEnd> commandList [ i <S2SV_ModStart> ] ) ; goto cleanup <S2SV_ModEnd> ; } } <S2SV_ModStart> ) ; goto cleanup <S2SV_ModEnd> ; } <S2SV_null>
```

## row 1442 — CWE-287 CVE-2014-4668 — clean

func 558 BPE, bug tại token 122, 1 đoạn sửa, target 24 BPE, token mới: `—`, CWE trong train: 17, giống ký tự: 0.756

**Nhãn:** `wrong_strategy` — đúng vị trí, thêm điều kiện cspn trên user thay vì kiểm tra passwd rỗng

```c
CWE-287 ret_t cherokee_validator_ldap_check ( cherokee_validator_ldap_t * ldap , cherokee_connection_t * conn ) { int re ; ret_t ret ; size_t size ; char * dn ; LDAPMessage * message ; LDAPMessage * first ; char * attrs [ ] = { LDAP_NO_ATTRS , NULL } ; cherokee_validator_ldap_props_t * props = VAL_LDAP_PROP ( ldap ) ; if ( ( conn -> validator == NULL ) || <S2SV_StartBug> cherokee_buffer_is_empty ( & conn -> validator -> user ) ) <S2SV_EndBug> return ret_error ; size = cherokee_buffer_cnt_cspn ( & conn -> validator -> user , 0 , "*()" ) ; if ( size != conn -> validator -> user . len ) return ret_error ; ret = init_filter ( ldap , props , conn ) ; if ( ret != ret_ok ) return ret ; re = ldap_search_s ( ldap -> conn , props -> basedn . buf , LDAP_SCOPE_SUBTREE , ldap -> filter . buf , attrs , 0 , & message ) ; if ( re != LDAP_SUCCESS ) {  …
```

Bản vá đúng:

```
<S2SV_ModStart> -> user ) || cherokee_buffer_is_empty ( & conn -> validator -> passwd )
```

Top-1:

```
<S2SV_ModStart> validator -> user ) || ( cherokee_buffer_cnt_cspn ( & conn -> validator -> user, 0, "*()" )
```

## row 1572 — CWE-119 CVE-2016-1621 — clean

func 2028 BPE, bug tại token 90, 25 đoạn sửa, target 1455 BPE, token mới: `4096 5 8 CONFIG_SPATIAL_SVC LAYER_CONTEXT VPX_CODEC_ABI_VERSION VPX_CODEC_MEM_ERROR VPX_CODEC_SPATIAL_SVC_LAYER_PSNR VPX_CODEC_SPATIAL_SVC_LAYER_SIZES VPX_ENCODER_ABI_VERSION data_sz endif free g_h g_w get_frame_pkt_flags get_image_bps is_one_pass_cbr_svc layer_context layer_psnr layer_size layer_sizes lc malloc multi_arf_allowed next_frame_flags number_spatial_layers number_temporal_layers output_cx_pkt output_cx_pkt_cb pkt_psnr pkt_sizes psnr_pkt sl spatial_layer_id svc ticks_to_timebase_units timebase timebase_units_to_ticks use_svc user_priv vp9_apply_encoding_flags vp9_zero vpx_rational_t`, CWE trong train: 1611, giống ký tự: 0.03

**Nhãn:** `multi_hunk_partial` — 25 đoạn, 1.455 BPE ≫ giới hạn decoder 256

```c
CWE-119 static vpx_codec_err_t encoder_encode ( vpx_codec_alg_priv_t * ctx , const vpx_image_t * img , vpx_codec_pts_t pts , unsigned long duration , vpx_enc_frame_flags_t flags , unsigned long deadline ) { vpx_codec_err_t res = VPX_CODEC_OK ; <S2SV_StartBug> if ( img ) <S2SV_EndBug> <S2SV_StartBug> res = validate_img ( ctx , img ) ; <S2SV_EndBug> pick_quickcompress_mode ( ctx , duration , deadline ) ; vpx_codec_pkt_list_init ( & ctx -> pkt_list ) ; if ( ( ( flags & VP8_EFLAG_NO_UPD_GF ) && ( flags & VP8_EFLAG_FORCE_GF ) ) || ( ( flags & VP8_EFLAG_NO_UPD_ARF ) && ( flags & VP8_EFLAG_FORCE_ARF ) ) ) { ctx -> base . err_detail = "Conflicting<S2SV_blank>flags." ; return VPX_CODE …
```

Bản vá đúng:

```
<S2SV_ModStart> = VPX_CODEC_OK ; VP9_COMP * const cpi = ctx -> cpi ; const vpx_rational_t * const timebase = & ctx -> cfg . g_timebase ; size_t data_sz ; <S2SV_ModStart> if ( img != NULL ) { <S2SV_ModEnd> res = validate_img <S2SV_ModStart> img ) ; if ( res == VPX_CODEC_OK && cpi != NULL ) { data_sz = ctx -> cfg . g_w * ctx -> cfg . g_h * get_image_bps ( img ) / 8 * ( cpi -> multi_arf_allowed ? 8 : 2 ) ; if ( data_sz < 4096 ) data_sz = 4096 ; if ( ctx -> cx_data == NULL || ctx -> cx_data_sz < data_sz ) { ctx -> cx_data_sz = data_sz ; free ( ctx -> cx_data ) ; ctx -> cx_data = ( unsigned char * ) malloc ( ctx -> cx_data_sz ) ; if ( ctx -> cx_data == NULL ) { return VPX_CODEC_MEM_ERROR ; } } } } <S2SV_ModStart> VPX_CODEC_INVALID_PARAM ; } vp9_apply_encoding_flags ( cpi , flags ) ; <S2SV_ModEnd> if ( ctx <S2SV_ModStart> == VPX_CODEC_OK && <S2SV_ModEnd> cpi != NULL <S2SV_ModStart> unsigned int lib_flags = 0 <S2SV_ModStart> ; int64_t dst_time_stamp = timebase_units_to_ticks ( timebase , pts ) ; int64_t dst_end_time_stamp = timebase_units_to_ticks ( timebase , pts + duration ) <S2SV_ModEnd> ; size_t size <S2SV_ModStart> & VPX_CODEC_USE_PSNR ) cpi <S2SV_ModEnd> -> b_calculate_psnr = <S2SV_ModStart> b_calculate_psnr = 1 <S2SV_ModEnd> ; if ( <S2SV_ModStart> ( vp9_receive_raw_frame ( cpi , flags | ctx -> next_frame_flags <S2SV_ModEnd> , & sd <S2SV_ModStart> ) ) { <S2SV_ModEnd> res = update_error_state <S2SV_ModStart> ) ; } ctx -> next_frame_flags = 0 ; <S2SV_ModStart> ctx -> cx_data_sz <S2SV_ModEnd> ; if ( <S2SV_ModStart> != vp9_get_compressed_data ( <S2SV_ModEnd> cpi , & <S2SV_ModStart> size ) { <S2SV_ModEnd> vpx_codec_cx_pkt_t pkt ; <S2SV_ModStart> vpx_codec_cx_pkt_t pkt ; # if CONFIG_SPATIAL_SVC if ( cpi -> use_svc ) cpi -> svc . layer_context [ cpi -> svc . spatial_layer_id * cpi -> svc . number_temporal_layers ] . layer_size += size ; # endif if ( ! <S2SV_ModEnd> cpi -> common <S2SV_ModStart> common . show_frame || ( cpi -> use_svc && cpi -> svc . spatial_layer_id < cpi -> svc . number_spatial_layers - 1 ) <S2SV_ModEnd> ) { if <S2SV_ModStart> -= size ; if ( ctx -> output_cx_pkt_cb . output_cx_pkt ) { pkt . kind = VPX_CODEC_CX_FRAME_PKT ; pkt . data . frame . pts = ticks_to_timebase_units ( timebase , dst_time_stamp ) ; pkt . data . frame . duration = ( unsigned long ) ticks_to_timebase_units ( timebase , <S2SV_ModEnd> dst_end_time_stamp - dst_time_stamp <S2SV_ModStart> ; pkt . data . frame . flags = get_frame_pkt_flags ( cpi , lib_flags ) ; pkt . data . frame . buf = ctx -> pending_cx_data ; pkt . data . frame . sz = size ; ctx -> pending_cx_data = NULL ; ctx -> pending_cx_data_sz = 0 ; ctx -> pending_frame_count = 0 ; ctx -> pending_frame_magnitude = 0 ; ctx -> output_cx_pkt_cb . output_cx_pkt ( & pkt , ctx -> output_cx_pkt_cb . user_priv ) ; } continue ; } pkt . <S2SV_ModStart> . pts = ticks_to_timebase_units ( timebase , dst_time_stamp ) <S2SV_ModEnd> ; pkt . <S2SV_ModStart> unsigned long ) ticks_to_timebase_units ( timebase , dst_end_time_stamp - dst_time_stamp <S2SV_ModEnd> ) ; pkt <S2SV_ModStart> . flags = get_frame_pkt_flags ( cpi , lib_flags ) <S2SV_ModEnd> ; if ( <S2SV_ModStart> += size ; if ( ! ctx -> output_cx_pkt_cb . output_cx_pkt ) <S2SV_ModStart> - 1 ; if ( ctx -> output_cx_pkt_cb . output_cx_pkt ) ctx -> output_cx_pkt_cb . output_cx_pkt ( & pkt , ctx -> output_cx_pkt_cb . user_priv ) ; else <S2SV_ModStart> -= size ; # if VPX_ENCODER_ABI_VERSION > ( 5 + VPX_CODEC_ABI_VERSION ) # if CONFIG_SPATIAL_SVC if ( cpi -> use_svc && ! ctx -> output_cx_pkt_cb . output_cx_pkt ) { vpx_codec_cx_pkt_t pkt_sizes , pkt_psnr ; int sl ; vp9_zero ( pkt_sizes ) ; vp9_zero ( pkt_psnr ) ; pkt_sizes . kind = VPX_CODEC_SPATIAL_SVC_LAYER_SIZES ; pkt_psnr . kind = VPX_CODEC_SPATIAL_SVC_LAYER_PSNR ; for ( sl = 0 ; sl < cpi -> svc . number_spatial_layers ; ++ sl ) { LAYER_CONTEXT * lc = & cpi -> svc . layer_context [ sl * cpi -> svc . number_temporal_layers ] ; pkt_sizes . data . layer_sizes [ sl ] = lc -> layer_size ; pkt_psnr . data . layer_psnr [ sl ] = lc -> psnr_pkt ; lc -> layer_size = 0 ; } vpx_codec_pkt_list_add ( & ctx -> pkt_list . head , & pkt_sizes ) ; vpx_codec_pkt_list_add ( & ctx -> pkt_list . head , & pkt_psnr ) ; } # endif # endif if ( is_one_pass_cbr_svc ( cpi ) && ( cpi -> svc . spatial_layer_id == cpi -> svc . number_spatial_layers - 1 ) ) { break ; }
```

Top-1:

```
<S2SV_ModStart> = VPX_CODEC_OK ; vpx_codec_pkt_list_init ( & ctx -> pkt_list ) ; <S2SV_ModStart>, img ) ; if ( ( flags & VP8_EFLAG_NO_REF_LAST ) && ( flags & VP8_EFLAG_NO_REF_GF ) && ( flags & VP8_EFLAG_NO_REF_ARF ) ) { int ref = 7 ; if ( flags & VP8_EFLAG_NO_REF_LAST ) ref ^= VP9_LAST_FLAG ; if ( flags & VP8_EFLAG_NO_REF_GF ) ref ^= VP9_GOLD_FLAG ; if ( flags & VP8_EFLAG_NO_REF_ARF ) ref ^= VP9_ALT_FLAG ; vp9_use_as_reference ( ctx -> cpi, ref ) ; } if ( flags & VP8_EFLAG_NO_UPD_LAST ) ref ^= VP9_LAST_FLAG ; if ( flags & VP8_EFLAG_NO_UPD_GF ) ref ^= VP9_GOLD
```

## row 1605 — CWE-000 CVE-2017-0393 — clean

func 156 BPE, bug tại token 75, 1 đoạn sửa, target 21 BPE, token mới: `—`, CWE trong train: 453, giống ký tự: 0.418

**Nhãn:** `wrong_strategy` — bản vá xoá lời gọi dealloc; top-1 đổi tên hàm không tồn tại

```c
CWE-000 int vp8_remove_decoder_instances ( struct frame_buffers * fb ) { if ( ! fb -> use_frame_threads ) { VP8D_COMP * pbi = fb -> pbi [ 0 ] ; if ( ! pbi ) return VPX_CODEC_ERROR ; # if CONFIG_MULTITHREAD <S2SV_StartBug> if ( pbi -> b_multithreaded_rd ) <S2SV_EndBug> vp8mt_de_alloc_temp_buffers ( pbi , pbi -> common . mb_rows ) ; vp8_decoder_remove_threads ( pbi ) ; # endif remove_decompressor ( pbi ) ; } else { } return VPX_CODEC_OK ; }

```

Bản vá đúng:

```
<S2SV_ModStart> # if CONFIG_MULTITHREAD <S2SV_ModEnd> vp8_decoder_remove_threads ( pbi
```

Top-1:

```
<S2SV_ModStart> -> b_multithreaded_rd ) vpx_de_alloc_temp_buffers <S2SV_ModEnd> ( pbi,
```

## row 1646 — CWE-125 CVE-2020-15889 — clean

func 271 BPE, bug tại token 48, 1 đoạn sửa, target 11 BPE, token mới: `—`, CWE trong train: 687, giống ký tự: 0.109

**Nhãn:** `wrong_strategy` — chỉ cần đổi một đối số thành g->allgc; top-1 viết lại và lặp

```c
CWE-125 static void youngcollection ( lua_State * L , global_State * g ) { GCObject * * psurvival ; lua_assert ( g -> gcstate == GCSpropagate ) ; <S2SV_StartBug> markold ( g , g -> survival , g -> reallyold ) ; <S2SV_EndBug> markold ( g , g -> finobj , g -> finobjrold ) ; atomic ( L ) ; psurvival = sweepgen ( L , g , & g -> allgc , g -> survival ) ; sweepgen ( L , g , psurvival , g -> reallyold ) ; g -> reallyold = g -> old ; g -> old = * psurvival ; g -> survival = g -> allgc ; psurvival = sweepgen ( L , g , & g -> finobj , g -> finobjsur ) ; sweepgen ( L , g , psurvival , g -> finobjrold ) ; g -> finobjrold = g ->  …
```

Bản vá đúng:

```
<S2SV_ModStart> , g -> allgc <S2SV_ModEnd> , g ->
```

Top-1:

```
<S2SV_ModStart> ; markold ( g, g -> allgc, g -> survival ) ; markold ( g, g -> reallyold ) ; markold ( g, g -> finobj, g -> finobjrold ) ; atomic ( L ) ; psurvival = sweepgen ( L, g, & g -> allgc, g -> survival ) ; sweepgen ( L, g, psurvival, g -> reallyold ) ; g -> reallyold = g -> old ; g -> old = * psurvival ; g -> survival = g -> allgc ; psurvival = sweepgen ( L, g, psurvival, g -> reallyold ) ; g -> reallyold = g -> old ; g -> old = * psurvival ; g -> survival = g -> allgc ; psurvival = sweepgen ( L, g, psurvival, g -> reallyold ) ; g -> reallyold = g -> old ; g -> reallyold = * psurvival ; g -> finobj = g -> finobj
```
