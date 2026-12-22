# Quasar Config Decryption Algorithm
# Created/Transpiled By: VXAZ
# Usage: After decompiling the malicious binary, isolate the Class/Struct where the AES256 Decryption resides in and extract the master key (MKey) and rfc salt array (RfcSalt) then insert the values in their respective locations in the following instructions
# Global Variables:
# 	(string) $MKey
# 	(byte[]) $RfcSalt
#	(int) $RfcIterations
#	(System.Security.Cryptography.Rfc2898DeriveBytes) $RfcDerive
#	(byte[]) $AESKey
#	(byte[]) $HMACKey
# Functions:
#	Decrypt:
#		Returns:
#		(Null) $null
#		(
#		Parameters:
#			(string) $encrypted

using namespace System.IO;
using namespace System.Security.Cryptography;

[String] $MKey = "Insert Master Key";
[byte[]] $RfcSalt = [byte[]](000, 00, 000, 00, 000, 00, 000, 000, 000, 000, 00, 000, 000, 00, 000, 000, 00, 000, 00, 00, 00, 00, 000, 000, 000, 000, 00, 00, 000, 000, 00, 000); # Insert Salt
[int] $RfcIterations = 50000;
[Rfc2898DeriveBytes] $RfcDerive = [Rfc2898DeriveBytes]::new($MKey, $RfcSalt, $RfcIterations);
[byte[]] $AESKey = $RfcDerive.GetBytes(32);
[byte[]] $HMACKey = $RfcDerive.GetBytes(64);

$RfcDerive.Dispose();
$RfcIterations = $null;
$RFCSalt = $null;
$MKey = $null;

function Decrypt([String] $encrypted)
{
	
	if (![String]::IsNullOrEmpty($encrypted))
	{
		try
		{
			[byte[]] $decrypted;
			[MemoryStream] $MStream = [MemoryStream]::new([Convert]::FromBase64String($encrypted));
			[AesCryptoServiceProvider] $AESInstance = [AesCryptoServiceProvider]::new();
			[HMACSHA256] $HMACInstance = [HMACSHA256]::new($HMACKey);
			$AESInstance.KeySize = 256;
			$AESInstance.BlockSize = 128;
			$AESInstance.Mode = [CipherMode]::CBC;
			$AESInstance.Padding = [PaddingMode]::PKCS7;
			$AESInstance.Key = $AESKey;
			
			# Validate Integrity Via HMAC
			[byte[]] $computedHash = $HMACInstance.ComputeHash($MStream.ToArray(), 32, $MStream.ToArray().Length - 32);
			[bool] $isIdentical = $true;
			[byte[]] $MSection = [Array]::CreateInstance([byte], 32);
			$MStream.Read($MSection, 0, $MSection.Length);
			if($computedHash.Length -eq $MSection.Length)
			{
				$i = $MSection.Length;
				while($i-- -ne 0)
				{
					if($computedHash[$i] -ne $MSection[$i])
					{
						$isIdentical = $false;
						break;
					}
				}
				
				if ($isIdentical)
				{
					# AES Decryption
					[byte[]] $AESIV = [Array]::CreateInstance([byte], 16);
					$MStream.Read($AESIV, 0, 16);
					$AESInstance.IV = $AESIV;
					[CryptoStream] $CStream = [CryptoStream]::new($MStream, $AESInstance.CreateDecryptor(), [CryptoStreamMode]::Read);
					[byte[]] $MStreamAlloc = [Array]::CreateInstance([byte], $MStream.Length - 16L + 1L);
					[byte[]] $CStreamAlloc = [Array]::CreateInstance([byte], $CStream.Read($MStreamAlloc, 0, $MStreamAlloc.Length));
					[Buffer]::BlockCopy($MStreamAlloc, 0, $CStreamAlloc, 0, $CStreamAlloc.Length);
					$decrypted = $CStreamAlloc;
					return $decrypted;
				}
				else
				{
					Write-Host "[Error]->[HMAC]: Hash Comparison Inequality";
				}
			}
			else
			{
				Write-Host "[Critical Error]->[HMAC]: Comparer Allocation Size Inequality";
			}
		}
		catch
		{
			Write-Error $_;
		}
		finally
		{
			if($HMACInstance -ne $null)
			{
				$HMACInstance.Dispose();
				$HMACInstance = $null;
			}
			
			if($CStream -ne $null)
			{
				$CStream.Dispose();
				$CStream = $null;
			}
			
			if($AESInstance -ne $null)
			{
				$AESInstance.Dispose();
				$AESInstance = $null;
			}
			
			if($MStream -ne $null)
			{
				$MStream.Dispose();
				$MStream = $null;
			}
			
			if($MStreamAlloc -ne $null)
			{
				$MStreamAlloc.Clear();
				$MStreamAlloc = $null;
			}
			
			if($HMACInstance -ne $null)
			{
				$HMACInstance.Dispose();
				$HMACInstance = $null;
			}
			
			if($HMACInstance -ne $null)
			{
				$HMACInstance.Dispose();
				$HMACInstance = $null;
			}
			
			if($HMACInstance -ne $null)
			{
				$HMACInstance.Dispose();
				$HMACInstance = $null;
			}
		}
	}

	return $null;	
}


# For Later Automation
$Decrypted = Decrypt "Base64";
if($Decrypted -ne $null)
{
	$Otp = [System.IO.File]::Create("./otp.data");
	$Otp.Write($Decrypted, 0, $Decrypted.Length);
	$Otp.Close();
	$Otp.Dispose();
	$Otp = $null;
}
