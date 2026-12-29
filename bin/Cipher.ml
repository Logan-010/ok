module Chacha20 = Mirage_crypto.Chacha20

let hchacha20 ~key ~nonce =
  if String.length key <> 32 then invalid_arg "HChaCha20: invalid key length";
  if String.length nonce <> 16 then
    invalid_arg "HChaCha20: invalid nonce length";

  let ctr =
    Int64.logand (Int64.of_int32 (String.get_int32_le nonce 0)) 0xffff_ffffL
  in

  let block =
    Chacha20.crypt ~key:(Chacha20.of_secret key) ~nonce:(String.sub nonce 4 12)
      ~ctr (String.make 64 '\x00')
  in

  let initial = "expand 32-byte k" ^ key ^ nonce in
  let subkey = Bytes.create 32 in

  let extract src dst =
    let word =
      Int32.sub
        (String.get_int32_le block src)
        (String.get_int32_le initial src)
    in
    Bytes.set_int32_le subkey dst word
  in

  for i = 0 to 3 do
    extract (i * 4) (i * 4);
    extract (48 + (i * 4)) (16 + (i * 4))
  done;

  Bytes.to_string subkey

let derive ~key ~nonce =
  if String.length nonce <> 24 then
    invalid_arg "XChaCha20: invalid nonce length";

  let subkey = hchacha20 ~key ~nonce:(String.sub nonce 0 16) in
  let nonce = String.make 4 '\x00' ^ String.sub nonce 16 8 in
  (Chacha20.of_secret subkey, nonce)

let authenticate_encrypt ~key ~nonce ?adata msg =
  let key, nonce = derive ~key ~nonce in
  Chacha20.authenticate_encrypt ~key ~nonce ?adata msg

let authenticate_decrypt ~key ~nonce ?adata msg =
  let key, nonce = derive ~key ~nonce in
  Chacha20.authenticate_decrypt ~key ~nonce ?adata msg
