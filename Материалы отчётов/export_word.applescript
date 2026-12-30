on run argv
    set docPath to item 1 of argv
    set pdfPath to item 2 of argv
    set docFile to POSIX file docPath
    set pdfFileName to (POSIX file pdfPath) as text
    tell application "Microsoft Word"
        open docFile
        set reportDoc to active document
        repaginate reportDoc
        save as reportDoc file name pdfFileName file format format PDF
        close reportDoc saving no
    end tell
end run
