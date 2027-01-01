import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:klavidor_parts/klavidor_parts.dart' as parts;
import 'package:klavidor_ports/klavidor_ports.dart';

export 'package:klavidor_ports/klavidor_ports.dart'
    show QrImageReader, ScannerFailure, ScannerFailureKind, ScannerPhase, ScannerSource, ScannerState;

/// Makes the [ScannerSource] each viewfinder on screen reads from: this build's camera,
/// from `klavidor_parts` (openspec: add-fdroid-release). Tests override it.
final scannerSourceProvider = Provider<ScannerSource Function()>((ref) => parts.newScannerSource);

/// Reads the QR code in a picture, with this build's decoder. Tests override it.
final qrImageReaderProvider = Provider<QrImageReader>((ref) => parts.newQrImageReader());
