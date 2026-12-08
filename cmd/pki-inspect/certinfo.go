package main

import (
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
)

func toCertInfo(cert *x509.Certificate) CertInfo {
	serial := ""
	if cert.SerialNumber != nil {
		serial = cert.SerialNumber.Text(16)
	}

	info := CertInfo{
		Subject:                     cert.Subject.String(),
		Issuer:                      cert.Issuer.String(),
		SerialNumber:                serial,
		NotBefore:                   cert.NotBefore,
		NotAfter:                    cert.NotAfter,
		DNSNames:                    append([]string(nil), cert.DNSNames...),
		EmailAddresses:              append([]string(nil), cert.EmailAddresses...),
		KeyUsage:                    keyUsageStrings(cert.KeyUsage),
		ExtKeyUsage:                 extKeyUsageStrings(cert.ExtKeyUsage),
		IsCA:                        cert.IsCA,
		BasicConstraintsValid:       cert.BasicConstraintsValid,
		MaxPathLen:                  cert.MaxPathLen,
		MaxPathLenZero:              cert.MaxPathLenZero,
		SubjectKeyID:                hexString(cert.SubjectKeyId),
		AuthorityKeyID:              hexString(cert.AuthorityKeyId),
		SignatureAlgorithm:          cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm:          cert.PublicKeyAlgorithm.String(),
		CRLDistributionPoints:       append([]string(nil), cert.CRLDistributionPoints...),
		OCSPServer:                  append([]string(nil), cert.OCSPServer...),
		IssuingCertificateURL:       append([]string(nil), cert.IssuingCertificateURL...),
		UnhandledCriticalExtensions: make([]string, 0, len(cert.UnhandledCriticalExtensions)),
	}

	for _, ip := range cert.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}

	for _, uri := range cert.URIs {
		if uri != nil {
			info.URIs = append(info.URIs, uri.String())
		}
	}

	for _, oid := range cert.UnhandledCriticalExtensions {
		info.UnhandledCriticalExtensions = append(info.UnhandledCriticalExtensions, oid.String())
	}

	return info
}

func hexString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func keyUsageStrings(ku x509.KeyUsage) []string {
	if ku == 0 {
		return nil
	}

	known := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "certSign"},
		{x509.KeyUsageCRLSign, "crlSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}

	var out []string
	for _, entry := range known {
		if ku&entry.bit != 0 {
			out = append(out, entry.name)
		}
	}

	return out
}

func extKeyUsageStrings(usages []x509.ExtKeyUsage) []string {
	if len(usages) == 0 {
		return nil
	}

	out := make([]string, 0, len(usages))
	for _, usage := range usages {
		out = append(out, extKeyUsageString(usage))
	}
	return out
}

func extKeyUsageString(usage x509.ExtKeyUsage) string {
	switch usage {
	case x509.ExtKeyUsageAny:
		return "any"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageIPSECEndSystem:
		return "ipsecEndSystem"
	case x509.ExtKeyUsageIPSECTunnel:
		return "ipsecTunnel"
	case x509.ExtKeyUsageIPSECUser:
		return "ipsecUser"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "ocspSigning"
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return "microsoftServerGatedCrypto"
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "netscapeServerGatedCrypto"
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return "microsoftCommercialCodeSigning"
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return "microsoftKernelCodeSigning"
	default:
		return fmt.Sprintf("unknown(%d)", int(usage))
	}
}
