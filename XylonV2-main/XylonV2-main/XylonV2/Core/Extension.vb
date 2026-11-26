Imports System.Runtime.CompilerServices

Module StringExtensions
    <Extension()>
    Function Contains(ByVal source As String, ByVal toCheck As String, ByVal comp As StringComparison) As Boolean
        If source Is Nothing Then Return False
        Return source.IndexOf(toCheck, comp) >= 0
    End Function
End Module
