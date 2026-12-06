export const SUPPORTED_SCAN_FILE_ACCEPT =
  '.py,.java,.js,.jsx,.ts,.tsx,.json,.html,.htm,.css,.txt,.env,.env.*,.csv,.log'

const SUPPORTED_SCAN_FILE_PATTERN =
  /(?:^\.env(?:\.[a-z0-9_-]+)?$|\.(?:py|java|js|jsx|ts|tsx|json|html|htm|css|txt|env|csv|log)$)/i

export function isSupportedScanFile(file) {
  return SUPPORTED_SCAN_FILE_PATTERN.test(file.name)
}
