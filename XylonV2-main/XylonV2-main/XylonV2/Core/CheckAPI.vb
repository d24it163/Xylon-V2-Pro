
Namespace Core

    Public Class CheckAPI

        Public Shared ExMan As String = String.Empty
        Public Shared Activactor As New CheckAPI(ExMan)

        Public Msage As String = "Welcome"

        Public Sub New(Optional ByVal Key As String = "")
            Core.Helper.Util.FNTY(New Notify)
        End Sub


    End Class

End Namespace
