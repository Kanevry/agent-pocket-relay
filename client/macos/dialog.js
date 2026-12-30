// Windows of Pocket Relay, with nothing but macOS itself. Secrets come through stdin, never as an argument.
//   osascript -l JavaScript dialog.js <kind> <title> <text> <button 1> [<button 2> ...]     kind: ask | text | code | qr
// Prints the button that was pressed; for "text" and "code" the input follows on the next line.
// DIALOG_IMAGE=<file> only draws the window into a PNG, for checking its looks.
ObjC.import('AppKit'); ObjC.import('CoreImage')

function env(name) {
  const value = $.NSProcessInfo.processInfo.environment.objectForKey(name)
  return value.isNil() ? '' : value.js
}
function qrImage(text, size) {
  const filter = $.CIFilter.filterWithName('CIQRCodeGenerator'); filter.setDefaults
  filter.setValueForKey($(text).dataUsingEncoding($.NSUTF8StringEncoding), 'inputMessage')
  filter.setValueForKey($('M'), 'inputCorrectionLevel')
  const raw = filter.outputImage, scale = Math.max(4, Math.ceil(size * 2 / raw.extent.size.width))
  const rep = $.NSCIImageRep.imageRepWithCIImage(raw.imageByApplyingTransform($.CGAffineTransformMakeScale(scale, scale)))
  const image = $.NSImage.alloc.initWithSize(rep.size); image.addRepresentation(rep)
  return image
}
function qrView() {
  const input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
  const secret = $.NSString.alloc.initWithDataEncoding(input, $.NSUTF8StringEncoding).js.trim()
  const box = $.NSBox.alloc.initWithFrame($.NSMakeRect(0, 0, 320, 320))   // white, in dark mode as well
  box.boxType = 4; box.titlePosition = 0; box.borderWidth = 0; box.cornerRadius = 12
  box.fillColor = $.NSColor.whiteColor; box.contentViewMargins = $.NSMakeSize(14, 14)
  const view = $.NSImageView.alloc.initWithFrame($.NSMakeRect(0, 0, 292, 292))
  view.image = qrImage(secret, 292); view.imageScaling = 3; box.contentView = view
  return box
}
function inputField(kind) {
  const field = $.NSTextField.alloc.initWithFrame($.NSMakeRect(0, 0, 300, kind === 'code' ? 36 : 24))
  if (kind === 'code') { field.font = $.NSFont.monospacedDigitSystemFontOfSizeWeight(20, 0); field.alignment = 1 }
  return field
}
function run([kind, title, text, ...buttons]) {
  const app = $.NSApplication.sharedApplication
  app.setActivationPolicy($.NSApplicationActivationPolicyAccessory)
  const alert = $.NSAlert.alloc.init; alert.messageText = $(title); alert.informativeText = $(text)
  buttons.forEach(b => alert.addButtonWithTitle($(b)))
  const symbol = $.NSImage.imageWithSystemSymbolNameAccessibilityDescription('iphone.radiowaves.left.and.right', $())
  if (!symbol.isNil()) alert.icon = symbol
  let field = null
  if (kind === 'qr') alert.accessoryView = qrView()
  if (kind === 'text' || kind === 'code') { field = inputField(kind); alert.accessoryView = field; alert.window.initialFirstResponder = field }
  alert.layout; alert.window.level = $.NSFloatingWindowLevel
  const file = env('DIALOG_IMAGE')
  if (file) {
    const view = alert.window.contentView.superview, rep = view.bitmapImageRepForCachingDisplayInRect(view.bounds)
    view.cacheDisplayInRectToBitmapImageRep(view.bounds, rep)
    rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $()).writeToFileAtomically($(file), true)
    return 'drawn'
  }
  app.activateIgnoringOtherApps(true)
  const pressed = alert.runModal - 1000
  return buttons[pressed] + (field ? '\n' + field.stringValue.js : '')
}
