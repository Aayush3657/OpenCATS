<?php
/**
 * CATS
 * Encryption Library
 */
class Encryption
{
    private $_td;
    private $useMcrypt = false;
    private $key;
    private $cipher = 'aes-256-cbc';
    private $iv;

    public function __construct($key, $algorithm, $mode = 'ecb', $iv = false)
    {
        if (function_exists('mcrypt_module_open'))
        {
            if ($mode != 'ecb' && $iv === false)
            {
                return false;
            }

            $this->_td = mcrypt_module_open($algorithm, '', $mode, '');
            if ($this->_td !== false)
            {
                $this->useMcrypt = true;

                if (strstr(PHP_OS, 'WIN') !== false)
                {
                    $randomSeed = MCRYPT_RAND;
                }
                else
                {
                    $randomSeed = MCRYPT_DEV_RANDOM;
                }

                if ($iv === false)
                {
                    $iv = mcrypt_create_iv(mcrypt_enc_get_iv_size($this->_td), $randomSeed);
                }
                else
                {
                    $iv = substr($iv, 0, mcrypt_enc_get_iv_size($this->_td));
                }

                $key = substr($key, 0, mcrypt_enc_get_key_size($this->_td));
                mcrypt_generic_init($this->_td, $key, $iv);
                return;
            }
        }

        $this->key = hash('sha256', (string) $key, true);
        $ivLength = openssl_cipher_iv_length($this->cipher);
        if ($iv === false)
        {
            $this->iv = random_bytes($ivLength);
        }
        else
        {
            $this->iv = substr((string) $iv . str_repeat("\0", $ivLength), 0, $ivLength);
        }
    }

    public function encrypt($plainText)
    {
        if ($this->useMcrypt)
        {
            return base64_encode(mcrypt_generic($this->_td, $plainText));
        }

        $encrypted = openssl_encrypt((string) $plainText, $this->cipher, $this->key, OPENSSL_RAW_DATA, $this->iv);
        return base64_encode($this->iv . $encrypted);
    }

    public function decrypt($cypherText)
    {
        if ($this->useMcrypt)
        {
            $plainText = mdecrypt_generic($this->_td, base64_decode($cypherText));
            return rtrim($plainText, "\0");
        }

        $decoded = base64_decode((string) $cypherText, true);
        if ($decoded === false)
        {
            return '';
        }

        $ivLength = openssl_cipher_iv_length($this->cipher);
        $iv = substr($decoded, 0, $ivLength);
        $payload = substr($decoded, $ivLength);

        $plainText = openssl_decrypt($payload, $this->cipher, $this->key, OPENSSL_RAW_DATA, $iv);
        if ($plainText === false)
        {
            return '';
        }

        return $plainText;
    }

    public function __destruct()
    {
        if ($this->useMcrypt)
        {
            mcrypt_generic_deinit($this->_td);
            mcrypt_module_close($this->_td);
        }
    }
}

?>
