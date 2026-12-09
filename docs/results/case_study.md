# PA-1 — Case study trên hàm toy ngoài dataset

Checkpoint: `MickyMike/VulRepair` · device: `cuda` · beam: `50` (from raw JSON, Tesla T4) · encoder/decoder: `512/256`

## 1. Eval subset CWE-787 / CWE-416 (beam 50)

| CWE | n | hits | %PP |
|---|---|---|---|
| CWE-787 | 53 | 16 | 30.2% |
| CWE-416 | 55 | 29 | 52.7% |

## 2. Hàm toy — kết quả sinh patch

| case | CWE | beam | exact@K | top-1 |
|---|---|---|---|---|
| cwe787-off-by-one-loop | CWE-787 | 50 | — | `<S2SV_ModStart> ++ ) { if ( i >= n ) break ;` |
| cwe787-unbounded-strcpy | CWE-787 | 50 | — | `<S2SV_ModStart> 16 ] ; snprintf ( buf, sizeof ( buf ), "%s", src ) ; snprintf ( buf, sizeof ( buf ), "%s",` |
| cwe787-last-element | CWE-787 | 50 | — | `<S2SV_ModStart> n ) { if ( n >= 0 ) <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <...` |
| cwe416-use-after-free | CWE-416 | 50 | — | `<S2SV_ModStart> ; return v <S2SV_ModEnd> ; } <S2SV_null>` |
| cwe416-double-free | CWE-416 | 50 | — | `<S2SV_ModStart> n ) ; n = get_node ( n ) ; if ( IS_ERR ( n ) ) { rdp_protocol_error ( "free_node", n ) ; return ; }` |

### cwe787-off-by-one-loop (CWE-787)

**Hàm lỗi (input):**

```c
void copy_n ( char * dst , const char * src , int n ) { int i ; for ( i = 0 ; i <= n ; i ++ ) { <S2SV_StartBug> dst [ i ] = src [ i ] ; <S2SV_EndBug> } }
```

**Reference fix:** `<S2SV_ModStart> i < n <S2SV_ModEnd>`

**Phân tích:** Off-by-one: the loop writes dst[n], one past the n valid bytes.

**Đánh giá thủ công:** Top-1 thêm guard `if ( i >= n ) break ;` — chặn ghi OOB nhưng bỏ phần copy còn lại; an toàn hơn nhưng không khớp reference.

**Exact match@50:** không

**Top-5 ứng viên:**

1. `<S2SV_ModStart> ++ ) { if ( i >= n ) break ;`
2. `<S2SV_ModStart> ++ ) { if ( i >= n ) return ;`
3. `<S2SV_ModStart> ++ ) { memcpy <S2SV_ModEnd> ( dst, <S2SV_ModStart> src [ i ], sizeof ( dst ) ) ;`
4. `<S2SV_ModStart> ++ ) { memcpy <S2SV_ModEnd> ( dst, <S2SV_ModStart> src [ i ], sizeof ( dst [ i ] ) ) ;`
5. `<S2SV_ModStart> ++ ) { memcpy <S2SV_ModEnd> ( dst [ <S2SV_ModStart> i ] = ( const char ) src [ i ] ;`


### cwe787-unbounded-strcpy (CWE-787)

**Hàm lỗi (input):**

```c
void copy_name ( const char * src ) { char buf [ 16 ] ; <S2SV_StartBug> strcpy ( buf , src ) ; <S2SV_EndBug> }
```

**Reference fix:** `<S2SV_ModStart> strncpy ( buf , src , sizeof ( buf ) - 1 ) <S2SV_ModEnd>`

**Phân tích:** Unbounded strcpy into a 16-byte stack buffer; the canonical fix bounds the copy.

**Đánh giá thủ công:** Top-1 dùng `snprintf ( buf , sizeof ( buf ) , "%s" , src )` — bản vá đúng ngữ nghĩa (bounded copy), khác reference `strncpy`; exact match 0.

**Exact match@50:** không

**Top-5 ứng viên:**

1. `<S2SV_ModStart> 16 ] ; snprintf ( buf, sizeof ( buf ), "%s", src ) ; snprintf ( buf, sizeof ( buf ), "%s",`
2. `<S2SV_ModStart> 16 ] ; strncpy <S2SV_ModEnd> ( buf, <S2SV_ModStart> src, sizeof ( buf ) <S2SV_ModEnd> ) ; free`
3. `<S2SV_ModStart> 16 ] ; snprintf ( buf, sizeof ( buf ), "%s", src ) ;`
4. `<S2SV_ModStart> 16 ] ; snprintf ( buf, 16, "Copying <S2SV_blank> name <S2SV_blank> from <S2SV_blank> %s <S2SV_blank> to <S2SV_blank> %s <S2SV_blank> is <S2SV_blank> not <S2SV_blank> supported\\n", src, __FILE__, __LINE__ ) ; snprintf ( buf, 16, "Copying <S2SV_blank> name <S2SV_blank> from <S2SV_blank> %s <S2SV_blank> to <S2SV_blank> %s <S2SV_blank> is <S2SV_blank> not <S2SV_blank> supported\\n", buf, src, __FILE__, __LINE__ ) ; snprintf ( buf, 16, "Copying <S2SV_blank> name <S2SV_blank> from <S2SV_blank> %s <S2SV_blank> to <S2SV_blank> %s <S2SV_blank> is <S2SV_blank> not <S2SV_blank> supported\\n", buf, src, __FILE__, __LINE__ ) ; snprintf ( buf, 16, "Copying <S2SV_blank> name <S2SV_blank> from <S2SV_blank> %s <S2SV_blank> to <S2SV_blank> %s <S2SV_blank> is <S2SV_blank> not <S2SV_blank> supported\\n", buf, src, __FILE__, __LINE__ ) ;`
5. `<S2SV_ModStart> 16 ] ; strncpy <S2SV_ModEnd> ( buf, <S2SV_ModStart> ( buf, src, sizeof ( buf ) <S2SV_ModEnd> ) ; }`


### cwe787-last-element (CWE-787)

**Hàm lỗi (input):**

```c
int last ( int * a , int n ) { <S2SV_StartBug> return a [ n ] ; <S2SV_EndBug> }
```

**Reference fix:** `<S2SV_ModStart> return a [ n - 1 ] ; <S2SV_ModEnd>`

**Phân tích:** Reads one element past an n-element array.

**Đánh giá thủ công:** Beam 50: top-1 rơi vào degenerate repetition `<S2SV_StartBug>` — không phải bản vá; sai. (Beam 10 chỉ thêm guard `n < 0` rồi vẫn `a [ n ]`, cũng vẫn OOB.)

**Exact match@50:** không

**Top-5 ứng viên:**

1. `<S2SV_ModStart> n ) { if ( n >= 0 ) <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug>`
2. `<S2SV_ModStart> n ) { if ( n < 0 ) return - 1 ; <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug>`
3. `<S2SV_ModStart> n ) { int i ; for ( i = 0 ; i < n ; i ++ ) if ( a [ i ] < 0 ) return - 1 ; <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug>`
4. `<S2SV_ModStart> n ) { int i ; for ( i = 0 ; i < n ; i ++ ) a [ i ] = * a <S2SV_ModEnd> [ n ] <S2SV_ModStart> n ] ; if ( i < 0 ) return - 1 ; <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug>`
5. `<S2SV_ModStart> n ) { int i ; for ( i = 0 ; i < n ; i ++ ) if ( a [ i ] >= 0 ) return a [ i <S2SV_ModStart> n ] ; if ( i < 0 ) return - 1 ; <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug> <S2SV_StartBug>`


### cwe416-use-after-free (CWE-416)

**Hàm lỗi (input):**

```c
int read_after_free ( struct node * n ) { int v = n -> value ; free ( n ) ; <S2SV_StartBug> return n -> value ; <S2SV_EndBug> }
```

**Reference fix:** `<S2SV_ModStart> return v ; <S2SV_ModEnd>`

**Phân tích:** Dereferences n after free; the saved value v is still live.

**Đánh giá thủ công:** Top-1 `... return v ...` — đúng ngữ nghĩa (dùng giá trị đã lưu trước khi free), chỉ khác vị trí dấu `;` và tag; exact match 0.

**Exact match@50:** không

**Top-5 ứng viên:**

1. `<S2SV_ModStart> ; return v <S2SV_ModEnd> ; } <S2SV_null>`
2. `<S2SV_ModStart> n ) ; n -> value = 0 ;`
3. `<S2SV_ModStart> ; n = lookup_node ( n -> name, NULL ) ; if ( IS_ERR ( n ) ) { rdp_protocol_error ( "read_after_free", v ) ; return v ; } return <S2SV_ModEnd> n -> value <S2SV_ModStart> -> value ; <S2SV_ModEnd> } <S2SV_null> <S2SV_null>`
4. `<S2SV_ModStart> ; n = first_free_node <S2SV_ModEnd> ( n ) <S2SV_ModStart> ; return v <S2SV_ModEnd> ; } <S2SV_null>`
5. `<S2SV_ModStart> ; n = lookup_node ( n -> name, NULL ) ; if ( IS_ERR ( v ) ) { rdp_protocol_error ( "read_after_free", v ) ; return v ; } return <S2SV_ModEnd> n -> value <S2SV_ModStart> -> value ; <S2SV_ModEnd> } <S2SV_null> <S2SV_null>`


### cwe416-double-free (CWE-416)

**Hàm lỗi (input):**

```c
void release_node ( struct node * n ) { free ( n ) ; <S2SV_StartBug> free ( n ) ; <S2SV_EndBug> }
```

**Reference fix:** `<S2SV_ModStart> n = NULL ; <S2SV_ModEnd>`

**Phân tích:** Second free on the same pointer; nulling it after the first free prevents the double free.

**Đánh giá thủ công:** Top-1 gọi `get_node`/`rdp_protocol_error` — không liên quan đến double free; sai.

**Exact match@50:** không

**Top-5 ứng viên:**

1. `<S2SV_ModStart> n ) ; n = get_node ( n ) ; if ( IS_ERR ( n ) ) { rdp_protocol_error ( "free_node", n ) ; return ; }`
2. `<S2SV_ModStart> n ) ; n = get_node ( n ) ; if ( IS_ERR ( n ) ) { rdp_protocol_error ( "free_node", n ) ; if ( IS_ERR ( n ) ) { rdp_protocol_error ( "free_node", n ) ; return ; } <S2SV_ModEnd> free ( n <S2SV_ModStart> ) ; } <S2SV_ModEnd> <S2SV_null> <S2SV_null> <S2SV_null>`
3. `<S2SV_ModStart> n ) ; n = get_node ( n ) ; if ( IS_ERR ( n ) ) { fprintf ( stderr, "%s: <S2SV_blank> Failed <S2SV_blank> to <S2SV_blank> free <S2SV_blank> node: <S2SV_blank> %s", __func__, strerror ( errno ) ) ; return ; }`
4. `<S2SV_ModStart> n ) ; n = get_node ( n ) ; if ( IS_ERR ( n ) ) { fprintf ( stderr, "%s: <S2SV_blank> Failed <S2SV_blank> to <S2SV_blank> free <S2SV_blank> node: <S2SV_blank> %s", __func__, strerror ( errno ) ) ; fprintf ( stderr, "%s: <S2SV_blank> Failed <S2SV_blank> to <S2SV_blank> free <S2SV_blank> node: <S2SV_blank> %s", __func__, strerror ( errno ) ) ; return ; } <S2SV_ModEnd> free ( n`
5. `<S2SV_ModStart> n ) ; n = get_node ( n ) ; if ( IS_ERR ( n ) ) { fprintf ( stderr, "%s: <S2SV_blank> Failed <S2SV_blank> to <S2SV_blank> free <S2SV_blank> node: <S2SV_blank> %s", __func__, strerror ( errno ) ) ; fprintf ( stderr, "%s: <S2SV_blank> Failed <S2SV_blank> to <S2SV_blank> free <S2SV_blank> node: <S2SV_blank> %s", __func__, strerror ( errno ) ) ; return ; }`

## 3. Ví dụ thật trong test set (đối chiếu)

| row | CWE | CVE | đúng | target (rút gọn) | prediction (rút gọn) |
|---|---|---|---|---|---|
| 288 | CWE-400 | CVE-2011-2918 | 1 | `<S2SV_ModStart> , 1 , <S2SV_ModEnd> regs , address ` | `<S2SV_ModStart>, 1, <S2SV_ModEnd> regs, address` |
| 608 | CWE-416 | CVE-2017-16528 | 1 | `<S2SV_ModStart> -> device_data ; cancel_autoload_drivers ( ) ; ` | `<S2SV_ModStart> -> device_data ; cancel_autoload_drivers ( ) ;` |
| 647 | CWE-416 | CVE-2018-11383 | 1 | `<S2SV_ModStart> ; RAnalOp next_op = { 0 } ` | `<S2SV_ModStart> ; RAnalOp next_op = { 0 }` |
| 1508 | CWE-416 | CVE-2014-9906 | 0 | `<S2SV_ModStart> ) ) { if ( imp_dbh -> pmysql ) ` | `<S2SV_ModStart> ) ) { if ( imp_dbh -> pmysql && mysql_errno ( imp_dbh -> pmysql ` |

## 4. Nhận xét

- Beam 50 chạy trên Tesla T4. Kết quả định tính vẫn cho thấy mô hình sinh được bản vá có nghĩa, không chỉ copy.
- Hàm toy nằm ngoài phân phối train (không có project/commit thật, không có `<S2SV_blank>` trong string literal); kết quả vì vậy chỉ dùng để phân tích định tính, không dùng để tính %PP.
- Exact match@50: 0/5. Bản vá đúng ngữ nghĩa nhưng khác token/tag vẫn bị tính 0 — minh chứng định tính cho hạn chế "exact match ≠ patch an toàn" của paper.
- Trên test set thật, CWE-787 chỉ đạt 30,2% và CWE-416 đạt 52,7% theo beam 50; đây là hai CWE được paper phân tích trong Table 2.

## 5. Độ tin cậy của case study

- Đây là kiểm tra **định tính**, không phải benchmark: input là hàm toy OOD, reference fix do nhóm tự viết (không lấy từ dataset), và chỉ có 5 mẫu. Không dùng 0/5 để suy ra %PP của model.
- Format input khớp `test.csv`: tiền tố `CWE-<id> ` + nguyên hàm, vùng lỗi bọc `<S2SV_StartBug>…<S2SV_EndBug>`; output là các đoạn `<S2SV_ModStart>…<S2SV_ModEnd>`.
- Control preprocessing: cùng input, padding động vs `padding='max_length'` 512 cho top-5 giống nhau ở beam 5 trên 2 case → khác biệt không đến từ tokenization/padding.
- Đối chiếu in-distribution: 3/4 ví dụ thật ở mục 3 đúng; full test 43,73% → model không hỏng. 0/5 exact phản ánh OOD + exact-match, không phải model vô dụng.
- Beam search không đơn điệu: case `last-element` ở beam 50 sinh degenerate repetition, trong khi beam 10 cho guard ngắn (vẫn OOB) → beam lớn tối ưu likelihood, không đảm bảo patch tốt hơn.
