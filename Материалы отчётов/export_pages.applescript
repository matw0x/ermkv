on run argv
    set docPath to item 1 of argv
    set pdfPath to item 2 of argv
    tell application "Pages"
        set reportDoc to open (POSIX file docPath)
        export reportDoc to (POSIX file pdfPath) as PDF
        close reportDoc saving no
    end tell
end run
